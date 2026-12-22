"""DM-4 baselines on the same 16 features and the same split as the Random Forest.

- B-rule: flag if sub_entropy >= e AND sub_len >= L. (e, L) chosen on VALIDATION:
    med rule  = max recall subject to FPR <= 1%       (same constraint as t_med)
    high rule = max recall subject to precision >= 0.95 (same constraint as t_high)
  Ties -> lower FPR, then smaller e, then smaller L. A rule has no score, so PR-AUC is n/a.
- B-LR: StandardScaler (fit on train only, inside the Pipeline) + LogisticRegression,
  small grid selected by the same grouped CV on train and the same selection metric as the RF
  (DECISIONS 2026-12-21: mean recall at FPR <= 1%, per-fold threshold; PR-AUC secondary).
- B-GBM: lightgbm.LGBMClassifier (DECISIONS 2026-12-14), small grid, same grouped CV and metric.
Thresholds for B-LR / B-GBM use the same validation rule as the RF (eval.metrics).
"""

from __future__ import annotations

import numpy as np

from features.lexical import FEATURE_NAMES

LR_GRID = {"C": [0.01, 0.1, 1.0, 10.0], "class_weight": [None, "balanced"]}
GBM_GRID = {"n_estimators": [200, 500], "num_leaves": [15, 63], "learning_rate": [0.05],
            "class_weight": [None, "balanced"]}
RULE_E_GRID = np.round(np.arange(0.0, 6.0001, 0.05), 2)
RULE_L_GRID = np.arange(1, 121)

I_LEN = FEATURE_NAMES.index("sub_len")
I_ENT = FEATURE_NAMES.index("sub_entropy")


def make_lr(params: dict, seed: int):
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler
    return Pipeline([("scale", StandardScaler()),
                     ("lr", LogisticRegression(max_iter=5000, random_state=seed, **params))])


def make_gbm(params: dict, seed: int):
    from lightgbm import LGBMClassifier
    return LGBMClassifier(random_state=seed, n_jobs=-1, verbose=-1, deterministic=True,
                          force_row_wise=True, **params)


def rule_predict(X: np.ndarray, e: float, L: int) -> np.ndarray:
    return (X[:, I_ENT] >= e - 1e-12) & (X[:, I_LEN] >= L)


def choose_rule(X: np.ndarray, y: np.ndarray, mode: str, max_fpr: float = 0.01,
                min_precision: float = 0.95) -> dict:
    """Grid over (e, L) on the given (validation) data."""
    P, N = int(y.sum()), int((1 - y).sum())
    ent, ln = X[:, I_ENT], X[:, I_LEN]
    best = None
    for L in RULE_L_GRID:
        m = ln >= L
        pe = np.sort(ent[m & (y == 1)])
        ne = np.sort(ent[m & (y == 0)])
        for e in RULE_E_GRID:
            tp = len(pe) - np.searchsorted(pe, e - 1e-12, side="left")
            fp = len(ne) - np.searchsorted(ne, e - 1e-12, side="left")
            fpr = fp / N
            prec = tp / (tp + fp) if tp + fp else 0.0
            ok = fpr <= max_fpr + 1e-12 if mode == "med" else (tp + fp > 0 and prec >= min_precision - 1e-12)
            if not ok:
                continue
            key = (-tp, fp, e, L)
            if best is None or key < best[0]:
                best = (key, {"e": float(e), "L": int(L), "tp": int(tp), "fp": int(fp)})
    return best[1] if best else {"e": None, "L": None, "tp": 0, "fp": 0}


def run_rule(Xva, mva):
    from ml.train import val_report
    y = mva["label"].to_numpy()
    med = choose_rule(Xva, y, "med")
    high = choose_rule(Xva, y, "high")
    out = {"params": {"med_rule": med, "high_rule": high,
                      "note": "flag if sub_entropy >= e and sub_len >= L; (e, L) chosen on validation"}}
    s_med = rule_predict(Xva, med["e"], med["L"]).astype(float) if med["e"] is not None else np.zeros(len(y))
    s_high = rule_predict(Xva, high["e"], high["L"]).astype(float) if high["e"] is not None else np.zeros(len(y))
    r_med = val_report(mva, s_med, t_med=0.5, t_high=0.5)
    r_high = val_report(mva, s_high, t_med=0.5, t_high=0.5)
    out["val"] = {
        "overall": {"pr_auc": float("nan"), "roc_auc": float("nan"), "note": "binary rule: no score"},
        "t_med": "rule", "t_high": "rule",
        "at_t_med": r_med["at_t_med"], "at_t_high": r_high["at_t_high"],
        "per_benign_source": {k: {"n_neg": v["n_neg"], "fpr_at_t_med": v["fpr_at_t_med"],
                                  "fpr_at_t_high": r_high["per_benign_source"][k]["fpr_at_t_high"]}
                              for k, v in r_med["per_benign_source"].items()},
    }
    return out


def run_scored(name, make, grid, Xtr, ytr, Xva, mva, folds, seed, log):
    from ml.train import grid_search, pick_best, val_report
    log(f" {name} grid:")
    res = grid_search(lambda p: make(p, seed), grid, Xtr, ytr, folds, log)
    best = pick_best(res)
    m = make(best["params"], seed).fit(Xtr, ytr)
    s = m.predict_proba(Xva)[:, 1]
    return {"params": best["params"], "cv_recall_at_fpr1_mean": best["cv_recall_at_fpr1_mean"],
            "cv_recall_at_fpr1_std": best["cv_recall_at_fpr1_std"], "cv_folds_best": best["folds"],
            "cv_pr_auc_mean": best["cv_pr_auc_mean"],
            "cv_pr_auc_std": best["cv_pr_auc_std"], "grid": res, "val": val_report(mva, s)}


def run_all(Xtr, ytr, Xva, mva, folds, seed, log=print) -> dict:
    out = {"B-rule": run_rule(Xva, mva)}
    log(f" B-rule: {out['B-rule']['params']['med_rule']} / {out['B-rule']['params']['high_rule']}")
    out["B-LR"] = run_scored("B-LR", make_lr, LR_GRID, Xtr, ytr, Xva, mva, folds, seed, log)
    out["B-GBM"] = run_scored("B-GBM", make_gbm, GBM_GRID, Xtr, ytr, Xva, mva, folds, seed, log)
    return out
