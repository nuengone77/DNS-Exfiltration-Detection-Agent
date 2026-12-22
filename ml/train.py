"""DM-4 training: Random Forest with grouped CV on TRAIN, evaluation on VALIDATION,
thresholds on validation, model + manifest + model card.

Data: data/processed/split_assignments.parquet (ml/split.py). Only the splits "train" and
"val" are ever loaded here (load_pool refuses anything else), so the benign test split,
test_unknown and robustness cannot be touched by this stage.

Features: ONLY features.build.build_feature_frame(qname) -> the 16 contract 7.2 features
(features.build.feature_matrix). No metadata column reaches a model.

Grouped CV on train (hyperparameter selection, DECISIONS 2026-12-21: mean over folds of recall at
FPR <= 1%, threshold set per fold on that fold's held-out benign; PR-AUC secondary / tie-break):
  fold k = positives of ONE train tool family (leave-one-family-out)
         + negatives of one of K registered-domain group folds (both benign sources),
  K = number of train families.

CLI (runs everything, writes models/<model_id>/ and results/dm4/dm4_results.json):
    .venv/Scripts/python -m ml.train
    .venv/Scripts/python -m ml.train --www-rule drop_bare_www_neg   # alternative rule
"""

from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import math
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from eval.metrics import (at_threshold, precision_at_prevalence, ranking_metrics,
                          select_t_high, select_t_med)
from features.build import build_feature_frame, feature_matrix
from features.lexical import FEATURE_NAMES, FEATURE_SPEC_VERSION
from ml.split import (DEFAULT_OUT as DEFAULT_ASSIGN, SRC_GT_BENIGN, SRC_LAB_BENIGN, WWW_MARK,
                      DEFAULT_MIN_POS_SUB_LEN, POS_LEN_MARK, assignments_path, manifest_path,
                      assign_groups, assignment_sha256)

SEED = 1234
ALLOWED_SPLITS = ("train", "val")
# drop_and_strip = DECISIONS 2026-12-20 (applied in ml/split.py to every split); keep = DM-4 run 1;
# drop_bare_www_neg = run-1 assignments with bare-www benign rows filtered at load (comparison only).
WWW_RULES = ("drop_and_strip", "keep", "drop_bare_www_neg")
DEFAULT_WWW_RULE = "drop_and_strip"
MAX_FPR = 0.01
MIN_PRECISION = 0.95

# Documented grid (plan 7.3; widened 2026-12-21 to include shallower / regularised trees):
# 4 x 3 x 3 = 36 configurations; n_estimators and max_features fixed to keep runtime reasonable.
RF_GRID = {
    "n_estimators": [200],
    "max_features": ["sqrt"],
    "max_depth": [6, 10, 16, None],
    "min_samples_leaf": [1, 5, 20],
    "class_weight": [None, "balanced", "balanced_subsample"],
}
RF_GRID_RUN1_RUN2 = {"n_estimators": [100, 300], "max_depth": [None, 10], "min_samples_leaf": [1, 5],
                     "max_features": ["sqrt", 0.5], "class_weight": [None, "balanced"]}
SELECTION_METRICS = ("recall_at_fpr1", "pr_auc")
DEFAULT_SELECTION = "recall_at_fpr1"

FORBIDDEN_MODEL_INPUTS = {"qtype", "rcode", "status", "ttl", "response_size", "packet_size", "src_ip",
                          "dst_ip", "ip", "source_host", "agent_id", "registered_domain", "process",
                          "pid", "guid", "image_path", "image_name", "meta_image_name", "label",
                          "source", "tool_family", "group", "split", "qname", "sub", "meta_session"}

RESULTS_DIR = Path("results/dm4")
MODELS_DIR = Path("models")


# ----------------------------------------------------------------- data
def load_pool(assign_path: Path | None = None, splits=ALLOWED_SPLITS, www_rule: str = DEFAULT_WWW_RULE,
              min_pos_sub_len: int = DEFAULT_MIN_POS_SUB_LEN):
    """Return (meta, X) for the requested splits; X = the 16 features in contract order."""
    bad = [s for s in splits if s not in ALLOWED_SPLITS]
    if bad:
        raise PermissionError(f"DM-4 may only load {ALLOWED_SPLITS}; refused {bad}")
    if www_rule not in WWW_RULES:
        raise ValueError(www_rule)
    split_rule = "drop_and_strip" if www_rule == "drop_and_strip" else "keep"
    if min_pos_sub_len and www_rule == "drop_bare_www_neg":
        raise ValueError("drop_bare_www_neg is a run-1 comparison rule; use min_pos_sub_len=0")
    assign_path = assign_path or assignments_path(split_rule, min_pos_sub_len)
    a = pd.read_parquet(assign_path)
    file_len = int(a[POS_LEN_MARK].iloc[0]) if POS_LEN_MARK in a.columns and len(a) else 0
    if POS_LEN_MARK in a.columns and a[POS_LEN_MARK].nunique() > 1:
        raise ValueError("mixed min_pos_sub_len values in one assignment file")
    if file_len != int(min_pos_sub_len):
        raise ValueError(f"assignment file {assign_path} has min_pos_sub_len {file_len}, expected {min_pos_sub_len}")
    file_rule = a[WWW_MARK].iloc[0] if WWW_MARK in a.columns and len(a) else "keep"
    if WWW_MARK in a.columns and a[WWW_MARK].nunique() > 1:
        raise ValueError("mixed www rules in one assignment file")
    if file_rule != split_rule:
        raise ValueError(f"assignment file {assign_path} has www rule {file_rule!r}, expected {split_rule!r}")
    meta = a[a["split"].isin(splits)].reset_index(drop=True).copy()
    meta["is_bare_www"] = meta["sub"] == "www"
    if www_rule == "drop_bare_www_neg":
        meta = meta[~((meta["label"] == 0) & meta["is_bare_www"])].reset_index(drop=True)
    X = feature_matrix(build_feature_frame(meta[["qname"]]))
    check_feature_names(list(X.columns))
    return meta, X


def check_feature_names(names: list[str]) -> None:
    if tuple(names) != tuple(FEATURE_NAMES):
        raise ValueError(f"feature columns {names} != contract {FEATURE_NAMES}")
    bad = set(names) & FORBIDDEN_MODEL_INPUTS
    if bad:
        raise ValueError(f"forbidden model inputs: {bad}")


def cv_folds(meta: pd.DataFrame, seed: int = SEED) -> list[tuple[np.ndarray, np.ndarray, str]]:
    """Grouped folds on TRAIN rows (positional indices into `meta`)."""
    pos_fams = sorted(meta.loc[meta["label"] == 1, "tool_family"].unique())
    k = len(pos_fams)
    if k < 2:
        raise ValueError("need >= 2 positive families for grouped CV")
    neg = meta[meta["label"] == 0]
    gsc = neg.groupby(["group", "source"]).size().unstack(fill_value=0).sort_index()
    gmap = assign_groups(gsc, {f"f{i}": 1.0 / k for i in range(k)}, seed)
    fold_of = np.full(len(meta), -1)
    is_pos = (meta["label"] == 1).to_numpy()
    fams = meta["tool_family"].to_numpy()
    for i, f in enumerate(pos_fams):
        fold_of[is_pos & (fams == f)] = i
    neg_fold = meta["group"].map(gmap).str[1:].astype(float).to_numpy()
    fold_of[~is_pos] = neg_fold[~is_pos].astype(int)
    assert (fold_of >= 0).all()
    out = []
    for i, f in enumerate(pos_fams):
        te = np.nonzero(fold_of == i)[0]
        tr = np.nonzero(fold_of != i)[0]
        out.append((tr, te, f))
    # group check: no group on both sides of any fold
    groups = meta["group"].to_numpy()
    for tr, te, _ in out:
        assert not (set(groups[tr]) & set(groups[te])), "group leak in CV fold"
    return out


def grid_iter(grid: dict):
    keys = list(grid)
    for vals in itertools.product(*(grid[k] for k in keys)):
        yield dict(zip(keys, vals))


def make_rf(params: dict, seed: int = SEED):
    from sklearn.ensemble import RandomForestClassifier
    return RandomForestClassifier(random_state=seed, n_jobs=-1, **params)


def fold_recall_at_fpr(y: np.ndarray, s: np.ndarray, max_fpr: float = MAX_FPR) -> tuple[float, float, float]:
    """Threshold from this fold's held-out benign (lowest t with FPR <= max_fpr, eval.metrics.select_t_med),
    then recall of this fold's held-out positives. Returns (t, recall, fpr)."""
    t = select_t_med(y, s, max_fpr)
    return t, float((s[y == 1] >= t).mean()), float((s[y == 0] >= t).mean())


def grid_search(make_model, grid: dict, X: np.ndarray, y: np.ndarray, folds, log=print) -> list[dict]:
    res = []
    for params in grid_iter(grid):
        t0 = time.perf_counter()
        per = []
        for tr, te, name in folds:
            m = make_model(params).fit(X[tr], y[tr])
            s = m.predict_proba(X[te])[:, 1]
            t, rec, fpr = fold_recall_at_fpr(y[te], s)
            per.append({"held_out_family": name, **ranking_metrics(y[te], s),
                        "t_fpr1": t, "recall_at_fpr1": rec, "fpr_at_t_fpr1": fpr})
        pr = [p["pr_auc"] for p in per]
        rc = [p["recall_at_fpr1"] for p in per]
        r = {"params": params, "cv_recall_at_fpr1_mean": float(np.mean(rc)), "cv_recall_at_fpr1_std": float(np.std(rc)),
             "cv_pr_auc_mean": float(np.mean(pr)), "cv_pr_auc_std": float(np.std(pr)),
             "cv_roc_auc_mean": float(np.mean([p["roc_auc"] for p in per])), "folds": per,
             "seconds": round(time.perf_counter() - t0, 1)}
        res.append(r)
        log(f"  {params} cv_recall@fpr1={r['cv_recall_at_fpr1_mean']:.4f} "
            f"[{' '.join(f'{p:.3f}' for p in rc)}] cv_pr_auc={r['cv_pr_auc_mean']:.5f} ({r['seconds']}s)")
    return res


def pick_best(res: list[dict], metric: str = DEFAULT_SELECTION) -> dict:
    """metric 'recall_at_fpr1' (DECISIONS 2026-12-21): highest mean recall at FPR <= 1%; ties -> higher mean
    PR-AUC, then grid order. metric 'pr_auc' (runs 1-2): highest mean PR-AUC; ties -> lower std, grid order."""
    if metric == "recall_at_fpr1":
        key = lambda ir: (-round(ir[1]["cv_recall_at_fpr1_mean"], 6), -round(ir[1]["cv_pr_auc_mean"], 6), ir[0])
    elif metric == "pr_auc":
        key = lambda ir: (-round(ir[1]["cv_pr_auc_mean"], 6), round(ir[1]["cv_pr_auc_std"], 6), ir[0])
    else:
        raise ValueError(metric)
    return sorted(enumerate(res), key=key)[0][1]


# ----------------------------------------------------------------- evaluation
def val_report(meta: pd.DataFrame, s: np.ndarray, t_med: float | None = None,
               t_high: float | None = None) -> dict:
    """All validation numbers for one model. Thresholds are chosen here (on validation) if None."""
    y = meta["label"].to_numpy()
    src = meta["source"].to_numpy()
    www = meta["is_bare_www"].to_numpy()
    if t_med is None:
        t_med = select_t_med(y, s, MAX_FPR)
    if t_high is None:
        t_high = select_t_high(y, s, MIN_PRECISION)
    out = {"overall": ranking_metrics(y, s), "t_med": t_med, "t_high": t_high,
           "at_t_med": at_threshold(y, s, t_med), "at_t_high": at_threshold(y, s, t_high),
           "per_benign_source": {}}
    pos = y == 1
    for name, mask in ((SRC_GT_BENIGN, src == SRC_GT_BENIGN), (SRC_LAB_BENIGN, src == SRC_LAB_BENIGN),
                       ("non_www_benign_all_sources", (y == 0) & ~www),
                       ("graphtunnel_benign_non_www", (src == SRC_GT_BENIGN) & ~www),
                       ("lab_benign_non_www", (src == SRC_LAB_BENIGN) & ~www)):
        sel = pos | mask
        if mask.sum() == 0:
            continue
        neg_s = s[mask]
        out["per_benign_source"][name] = {
            "n_neg": int(mask.sum()),
            **{k: v for k, v in ranking_metrics(y[sel], s[sel]).items() if k in ("pr_auc", "roc_auc")},
            "fpr_at_t_med": float((neg_s >= t_med).mean()),
            "fpr_at_t_high": float((neg_s >= t_high).mean()),
            "precision_at_t_med_vs_this_source": at_threshold(y[sel], s[sel], t_med)["precision"],
        }
    r, f = out["at_t_med"]["recall"], out["at_t_med"]["fpr"]
    out["hypothetical_precision_at_t_med"] = {
        "prior_1_in_100": precision_at_prevalence(r, f, 0.01),
        "prior_1_in_10000": precision_at_prevalence(r, f, 0.0001),
        "note": "calculation from validation TPR/FPR, not a measurement",
    }
    return out


def leakage_diagnostics(meta_tr: pd.DataFrame, X_tr: np.ndarray, meta_va: pd.DataFrame, X_va: np.ndarray) -> dict:
    """Checks to run before believing high validation numbers."""
    from sklearn.metrics import roc_auc_score
    d: dict = {}
    d["qname_overlap_train_val"] = int(len(set(meta_tr["qname"]) & set(meta_va["qname"])))
    d["group_overlap_train_val"] = int(len(set(meta_tr["group"]) & set(meta_va["group"])))
    d["regdomain_overlap_train_val_negatives"] = int(len(
        set(meta_tr.loc[meta_tr.label == 0, "registered_domain"]) & set(meta_va.loc[meta_va.label == 0, "registered_domain"])))
    tr_keys = pd.Series([r.tobytes() for r in np.ascontiguousarray(X_tr)])
    va_keys = pd.Series([r.tobytes() for r in np.ascontiguousarray(X_va)])
    tr_lab = pd.DataFrame({"k": tr_keys, "y": meta_tr["label"].to_numpy()})
    lab_per_key = tr_lab.groupby("k")["y"].nunique()
    d["train_feature_vectors_unique"] = int(tr_keys.nunique())
    d["train_feature_vectors_with_both_labels"] = int((lab_per_key > 1).sum())
    in_tr = va_keys.isin(set(tr_keys))
    yv = meta_va["label"].to_numpy()
    d["val_rows_whose_exact_feature_vector_is_in_train"] = {
        "pos": float(in_tr[yv == 1].mean()), "neg": float(in_tr[yv == 0].mean()),
        "neg_non_www": float(in_tr[(yv == 0) & ~meta_va["is_bare_www"].to_numpy()].mean()),
    }
    single = {}
    for j, n in enumerate(FEATURE_NAMES):
        try:
            a = roc_auc_score(yv, X_va[:, j])
        except ValueError:
            a = float("nan")
        single[n] = round(float(max(a, 1 - a)), 4)
    d["single_feature_val_roc_auc_(max(a,1-a))"] = dict(sorted(single.items(), key=lambda kv: -kv[1]))
    # registered domain is not encoded: features from qname == features from sub alone
    # with any other registered domain appended
    sample = meta_va.sample(min(5000, len(meta_va)), random_state=SEED)
    alt = build_feature_frame(pd.DataFrame({"qname": sample["sub"] + ".exfil-lab.test"}))
    same = np.allclose(alt.to_numpy(), X_va[sample.index.to_numpy()])
    d["features_unchanged_when_registered_domain_replaced"] = {"rows_checked": int(len(sample)), "all_equal": bool(same)}
    pos_sub = meta_va.loc[meta_va.label == 1, "sub"]
    d["positive_subs_containing_tunnel_domain_text"] = int(pos_sub.str.contains("ggy666").sum())
    return d



def oof_thresholds(make_model, params, Xtr, ytr, folds, mtr: pd.DataFrame, mva: pd.DataFrame, s_va) -> dict:
    """INFORMATION ONLY (validation design undecided): thresholds from pooled out-of-fold scores of the
    grouped CV on train, then applied to validation. Pooled scores come from 4 different fold models."""
    from eval.metrics import counts_by_threshold
    oof = np.full(len(ytr), np.nan)
    for tr, te, _ in folds:
        oof[te] = make_model(params).fit(Xtr[tr], ytr[tr]).predict_proba(Xtr[te])[:, 1]
    assert not np.isnan(oof).any(), "every train row must be in exactly one CV test fold"
    t_med = select_t_med(ytr, oof, MAX_FPR)
    t_high = select_t_high(ytr, oof, MIN_PRECISION)
    thr, tp, fp, P, N = counts_by_threshold(ytr, oof)
    prec100 = np.array([precision_at_prevalence(a / P, b / N, 0.01) for a, b in zip(tp, fp)])
    ok = prec100 >= MIN_PRECISION - 1e-12
    t_high_prev = float(thr[np.argmax(ok)]) if ok.any() else math.inf
    src = mtr["source"].to_numpy()
    fam = mtr["tool_family"].to_numpy()

    def on_train(t):
        r = at_threshold(ytr, oof, t)
        r["recall_per_family"] = {f: float((oof[(ytr == 1) & (fam == f)] >= t).mean())
                                  for f in sorted(set(fam[ytr == 1]))}
        r["fpr_gt_benign"] = float((oof[(ytr == 0) & (src == SRC_GT_BENIGN)] >= t).mean())
        r["fpr_lab_benign"] = float((oof[(ytr == 0) & (src == SRC_LAB_BENIGN)] >= t).mean())
        r["precision_at_prevalence_1_in_100"] = precision_at_prevalence(r["recall"], r["fpr"], 0.01)
        return r

    def on_val(t):
        rep = val_report(mva, s_va, t_med=t, t_high=t)
        return {"recall": rep["at_t_med"]["recall"], "fpr": rep["at_t_med"]["fpr"],
                "precision": rep["at_t_med"]["precision"],
                "fpr_gt_benign": rep["per_benign_source"][SRC_GT_BENIGN]["fpr_at_t_med"],
                "fpr_lab_benign": rep["per_benign_source"][SRC_LAB_BENIGN]["fpr_at_t_med"]}

    out = {"note": "information only; not the DECISIONS rule; validation design undecided",
           "oof_ranking": ranking_metrics(ytr, oof),
           "t_med_oof": t_med, "t_high_oof": t_high, "t_high_prev_1_in_100": t_high_prev}
    for name, t in (("t_med_oof", t_med), ("t_high_oof", t_high), ("t_high_prev_1_in_100", t_high_prev)):
        out[f"{name}_on_train_oof"] = on_train(t)
        out[f"{name}_on_val"] = on_val(t)
    return out

# ----------------------------------------------------------------- save
def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def library_versions() -> dict:
    import joblib, lightgbm, scipy, sklearn
    return {"python": platform.python_version(), "scikit-learn": sklearn.__version__, "numpy": np.__version__,
            "pandas": pd.__version__, "scipy": scipy.__version__, "joblib": joblib.__version__,
            "lightgbm": lightgbm.__version__}


def save_model(model, model_id: str, manifest: dict, card: str, out_root: Path = MODELS_DIR) -> dict:
    import joblib
    d = out_root / model_id
    d.mkdir(parents=True, exist_ok=True)
    p = d / "model.joblib"
    joblib.dump(model, p, compress=3)
    manifest = {**manifest, "model_sha256": _sha256(p), "model_bytes": p.stat().st_size}
    (d / "manifest.json").write_text(json.dumps(manifest, indent=1, default=_json_default), encoding="utf-8")
    (d / "model_card.md").write_text(card.replace("{{MODEL_SHA256}}", manifest["model_sha256"])
                                     .replace("{{MODEL_BYTES}}", str(manifest["model_bytes"])), encoding="utf-8")
    return manifest


def _json_default(o):
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.floating,)):
        return float(o)
    if isinstance(o, float) and math.isinf(o):
        return "inf"
    return str(o)


# ----------------------------------------------------------------- main
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="DM-4 training")
    ap.add_argument("--assign", type=Path, default=None, help="default depends on --www-rule")
    ap.add_argument("--www-rule", choices=WWW_RULES, default=DEFAULT_WWW_RULE)
    ap.add_argument("--min-pos-sub-len", type=int, default=DEFAULT_MIN_POS_SUB_LEN,
                    help="positives with len(sub) <= N were dropped in ml/split.py (0 = off); must match the file")
    ap.add_argument("--seed", type=int, default=SEED)
    ap.add_argument("--skip-analysis", action="store_true")
    ap.add_argument("--date", default=datetime.now().strftime("%Y%m%d"))
    ap.add_argument("--results", type=Path, default=RESULTS_DIR)
    args = ap.parse_args(argv)
    from ml import analysis, baselines

    T0 = time.perf_counter()
    log = lambda m: print(m, flush=True)
    args.assign = args.assign or assignments_path("drop_and_strip" if args.www_rule == "drop_and_strip" else "keep",
                                                  args.min_pos_sub_len)
    split_man = json.loads(manifest_path(args.assign).read_text(encoding="utf-8"))
    a_sha = split_man["assignment_sha256"]
    meta, Xdf = load_pool(args.assign, www_rule=args.www_rule, min_pos_sub_len=args.min_pos_sub_len)
    X = Xdf.to_numpy(dtype=float)
    y = meta["label"].to_numpy()
    tr = (meta["split"] == "train").to_numpy()
    va = (meta["split"] == "val").to_numpy()
    mtr, mva = meta[tr].reset_index(drop=True), meta[va].reset_index(drop=True)
    Xtr, Xva, ytr, yva = X[tr], X[va], y[tr], y[va]
    log(f"train {len(mtr)} (pos {ytr.sum()}), val {len(mva)} (pos {yva.sum()}), www_rule={args.www_rule}, "
        f"min_pos_sub_len={args.min_pos_sub_len}")

    folds = cv_folds(mtr, args.seed)
    log("RF grid search (grouped CV on train):")
    rf_res = grid_search(lambda p: make_rf(p, args.seed), RF_GRID, Xtr, ytr, folds, log)
    best = pick_best(rf_res)
    best_by_pr = pick_best(rf_res, "pr_auc")
    log(f"best RF: {best['params']} cv_recall@fpr1={best['cv_recall_at_fpr1_mean']:.4f} "
        f"cv_pr_auc={best['cv_pr_auc_mean']:.5f}; (by PR-AUC would be {best_by_pr['params']})")
    rf = make_rf(best["params"], args.seed).fit(Xtr, ytr)
    s_rf = rf.predict_proba(Xva)[:, 1]
    rf_val = val_report(mva, s_rf)
    importances = dict(sorted(zip(FEATURE_NAMES, map(float, rf.feature_importances_)), key=lambda kv: -kv[1]))

    log("out-of-fold thresholds (information only):")
    oof = oof_thresholds(lambda p: make_rf(p, args.seed), best["params"], Xtr, ytr, folds, mtr, mva, s_rf)
    log(f"  oof t_med={oof['t_med_oof']:.6g} t_high={oof['t_high_oof']:.6g} t_high_prev100={oof['t_high_prev_1_in_100']:.6g}")

    log("baselines:")
    base = baselines.run_all(Xtr, ytr, Xva, mva, folds, args.seed, log)
    diag = leakage_diagnostics(mtr, Xtr, mva, Xva)

    results = {
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "www_rule": args.www_rule, "min_pos_sub_len": args.min_pos_sub_len, "seed": args.seed,
        "assignment_sha256": a_sha, "selection_metric": DEFAULT_SELECTION,
        "rf_best_if_selected_by_pr_auc": {k: best_by_pr[k] for k in ("params", "cv_recall_at_fpr1_mean",
                                                                     "cv_pr_auc_mean")},
        "rows": {"train": {"pos": int(ytr.sum()), "neg": int((ytr == 0).sum())},
                 "val": {"pos": int(yva.sum()), "neg": int((yva == 0).sum())}},
        "rows_by_split_source": {f"{s}|{src}": int(n) for (s, src), n in meta.groupby(["split", "source"]).size().items()},
        "cv_folds": [{"held_out_family": f, "n_train": int(len(a_)), "n_test": int(len(b_))} for a_, b_, f in folds],
        "rf_grid": rf_res, "rf_best": best, "rf_val": rf_val, "rf_importances": importances,
        "baselines": base, "leakage_diagnostics": diag, "oof_thresholds_info_only": oof,
    }
    if not args.skip_analysis:
        results["analysis"] = analysis.run_all(meta, X, best["params"], rf, s_rf, rf_val, args.seed, log,
                                               www_rule=args.www_rule)

    model_id = f"rf_fs{FEATURE_SPEC_VERSION}_{args.date}" + run_suffix(args.www_rule, args.min_pos_sub_len)
    manifest, card = build_manifest_and_card(model_id, best, rf_val, importances, base, split_man, meta,
                                             args, results)
    saved = save_model(rf, model_id, manifest, card)
    results["saved_model"] = {"model_id": model_id, "model_sha256": saved["model_sha256"],
                              "model_bytes": saved["model_bytes"]}
    results["seconds_total"] = round(time.perf_counter() - T0, 1)
    args.results.mkdir(parents=True, exist_ok=True)
    rp = args.results / (f"dm4_results_{run_tag(args.www_rule, args.min_pos_sub_len)}"
                         + ("_noanalysis" if args.skip_analysis else "") + ".json")
    rp.write_text(json.dumps(results, indent=1, default=_json_default), encoding="utf-8")
    log(f"wrote {rp} and models/{model_id}/ in {results['seconds_total']}s")
    return 0


def run_suffix(www_rule: str, min_pos_sub_len: int) -> str:
    """Model-id suffix: '' (keep), '_nowww', '_www', '_dc' (drop_and_strip + min_pos_sub_len 10), '_www_posN'."""
    base = {"keep": "", "drop_bare_www_neg": "_nowww", "drop_and_strip": "_www"}[www_rule]
    if not min_pos_sub_len:
        return base
    if www_rule == "drop_and_strip" and min_pos_sub_len == DEFAULT_MIN_POS_SUB_LEN:
        return "_dc"
    return f"{base}_pos{min_pos_sub_len}"


def run_tag(www_rule: str, min_pos_sub_len: int) -> str:
    """Results-file tag: 'keep', 'drop_and_strip' (runs 1-2), 'drop_and_strip_dc10' etc."""
    return www_rule + (f"_dc{min_pos_sub_len}" if min_pos_sub_len else "")


def build_manifest_and_card(model_id, best, rf_val, importances, base, split_man, meta, args, results):
    gt_man_p = Path("data/processed/manifest.json")
    lab_man_p = Path("data/processed/lab_benign_manifest.json")
    lab_man = json.loads(lab_man_p.read_text(encoding="utf-8"))
    counts = split_man["counts"]

    def rows_for(sources):
        out = {}
        for sp in ("train", "val", "test"):
            out[sp] = {"pos": 0, "neg": 0}
            for k, v in counts.items():
                s, src, l = k.split("|")
                if s == sp and src in sources:
                    out[sp]["pos" if l == "1" else "neg"] += v
        return out

    thresholds = {"t_med": rf_val["t_med"], "t_high": rf_val["t_high"]}
    warnings = []
    if rf_val["t_high"] < rf_val["t_med"]:
        warnings.append(
            f"t_high ({rf_val['t_high']:.3g}) < t_med ({rf_val['t_med']:.3g}): the DECISIONS rule 'lowest threshold with "
            f"precision >= 0.95' depends on the validation class balance ({results['rows']['val']['pos']} pos / "
            f"{results['rows']['val']['neg']} neg) and is reached while FPR = {rf_val['at_t_high']['fpr']:.3f}. "
            "HIGH would be wider than MEDIUM. Reported as computed; humans must decide the rule before DM-6.")
    single = results["leakage_diagnostics"]["single_feature_val_roc_auc_(max(a,1-a))"]
    if max(single.values()) >= 0.999:
        top = [k for k, v in single.items() if v >= 0.999]
        warnings.append(f"Validation positives (one family) are separable by a single feature ({', '.join(top)}: "
                        "AUC >= 0.999), so validation is an easy case for a simple length rule; see the grouped-CV "
                        "numbers for harder families.")
    if rf_val["at_t_med"]["recall"] < 0.5:
        warnings.append(f"RF validation recall at t_med is only {rf_val['at_t_med']['recall']:.3f} (t_med = "
                        f"{rf_val['t_med']:.4g}): some benign names score above every validation positive. "
                        "Do not deploy this model/threshold pair without a human decision.")
    manifest = {
        "model_id": model_id,
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "algorithm": "RandomForestClassifier",
        "feature_spec_version": FEATURE_SPEC_VERSION,
        "feature_names": list(FEATURE_NAMES),
        "thresholds": thresholds,
        "threshold_rule": "on validation only: t_med = lowest threshold with FPR <= 1%; "
                          "t_high = lowest threshold with precision >= 0.95; predict positive if p >= t",
        "hyperparameters": {**best["params"], "random_state": args.seed},
        "hyperparameter_selection": {
            "method": "leave-one-family-out grouped CV on train; metric = mean recall at FPR <= 1% (threshold set "
                      "per fold on that fold's held-out benign); ties -> higher mean PR-AUC, then grid order",
            "decision": "DECISIONS 2026-12-21 'Model-selection metric'",
            "grid": RF_GRID, "cv_recall_at_fpr1_mean": best["cv_recall_at_fpr1_mean"],
            "cv_recall_at_fpr1_std": best["cv_recall_at_fpr1_std"],
            "cv_pr_auc_mean": best["cv_pr_auc_mean"], "cv_pr_auc_std": best["cv_pr_auc_std"],
            "best_if_selected_by_pr_auc": results["rf_best_if_selected_by_pr_auc"]},
        "positive_filter": {
            "min_pos_sub_len": args.min_pos_sub_len,
            "description": (f"after the www rule, positive rows with len(sub) <= {args.min_pos_sub_len} were dropped "
                            "in every positive set (train/val/test_unknown/robustness); benign rows not filtered; "
                            "dedupe after the transforms, before the split" if args.min_pos_sub_len else "off"),
            "decision": "DECISIONS 2026-12-21 'Positive label = data-carrying tunnel queries only'"
                        if args.min_pos_sub_len == DEFAULT_MIN_POS_SUB_LEN else "comparison / not the decided value",
            "counts": {k: split_man.get(k) for k in ("pos_len_filter_graphtunnel", "pos_len_filter_lab")},
            "inference": "unchanged; short control/polling queries (<= cutoff) are a documented per-query limit"},
        "www_rule": {"name": args.www_rule, "description": WWW_RULE_TEXT[args.www_rule],
                     "decision": "DECISIONS 2026-12-20 (docs/plan_latest.md, 'www artifact rule')"
                     if args.www_rule == "drop_and_strip" else "comparison run, not the decided rule",
                     "transform_counts": {k: split_man.get(k) for k in (
                         "www_transform_graphtunnel", "www_transform_lab",
                         "dedupe_after_www_transform_graphtunnel_rows_removed")},
                     "inference": "unchanged: the deployed agent/server compute features from the real qname"},
        "thresholds_oof_info_only": {k: results["oof_thresholds_info_only"][k] for k in
                                     ("t_med_oof", "t_high_oof", "t_high_prev_1_in_100", "note")},
        "training_data": [
            {"name": "GraphTunnel-DNS-Tunnel-Datasets", "version_or_date": "GitHub ggyggy666/DNS-Tunnel-Datasets, captures 2023-08..10",
             "parquet_sha256": split_man["inputs"]["graphtunnel"]["sha256"],
             "dm2_manifest_sha256": _sha256(gt_man_p),
             "files_sha256": "per-pcap sha256 listed in data/processed/manifest.json (DM-2) and the DM-1 report",
             "folders_used": "tunnel/ minus dns2tcp-key/ (label 1), normal/ (label 0)",
             "rows": rows_for({"graphtunnel_tunnel", "graphtunnel_benign"}),
             "license_note": "No LICENSE file; README asks to cite the dataset and the GraphTunnel paper "
                             "(IEEE document 10636232). No redistribution of raw data."},
            {"name": "lab_benign (own Windows lab VM, Sysmon Event ID 22, benign only)",
             "version_or_date": "sessions 2026-12-07 .. 2026-12-14",
             "files_sha256": {"xml": lab_man["input"]["xml_sha256"], "sessions": lab_man["input"]["sessions_sha256"]},
             "parquet_sha256": split_man["inputs"]["lab_benign"]["sha256"],
             "rows": rows_for({"lab_benign"}),
             "license_note": "own lab data from a dedicated VM and accounts; not redistributed"},
        ],
        "split": {"group_key": {"positive": "tool_family", "negative": "registered_domain"},
                  "seed": split_man["negatives"]["seed"], "assignment_sha256": split_man["assignment_sha256"],
                  "val_family": split_man["positives"]["val_family"], "ratios_negative": split_man["negatives"]["ratios"]},
        "class_counts_per_split_and_source": counts,
        "validation_metrics": {
            "pr_auc": rf_val["overall"]["pr_auc"], "roc_auc": rf_val["overall"]["roc_auc"],
            "at_t_med": rf_val["at_t_med"], "at_t_high": rf_val["at_t_high"],
            "per_benign_source": rf_val["per_benign_source"]},
        "feature_importances": importances,
        "warnings": warnings,
        "grouped_cv_per_family": best["folds"],
        "test_split_used": False,
        "library_versions": library_versions(),
        "source_sha256": {p: _sha256(Path(p)) for p in ("ml/train.py", "ml/split.py", "ml/baselines.py",
                                                         "ml/analysis.py", "ml/lab_benign.py", "eval/metrics.py",
                                                         "features/lexical.py", "features/build.py", "common/domain.py")},
        "known_limitations": KNOWN_LIMITATIONS,
    }
    v = rf_val
    pbs = v["per_benign_source"]
    lines = [
        f"# Model card: {model_id}",
        "",
        "Random Forest, one DNS query name at a time (M1). Label 1 = DNS tunnel traffic (tunnel/C2/shell tools), "
        "not file exfiltration specifically. Validation numbers only; the test split was NOT used.",
        "",
        *(["## WARNINGS", *[f"- {w}" for w in warnings], ""] if warnings else []),
        "## Files",
        f"- model.joblib sha256 `{{{{MODEL_SHA256}}}}` ({{{{MODEL_BYTES}}}} bytes). joblib is pickle: verify the hash before loading.",
        f"- scikit-learn {library_versions()['scikit-learn']} must be used to load it.",
        "",
        "## Inputs",
        "The 16 lexical features of contract 7.2 (FEATURE_SPEC_VERSION 1.0), computed from the subdomain only by "
        "features/build.py. Not used: qtype, TTL, sizes, IPs, process fields, agent_id, the registered domain.",
        "",
        "## Training data",
        "- GraphTunnel / DNS-Tunnel-Datasets: tunnel/ (dnscat2, DNS-shell, iodine, tuns in train; dnspot = validation family) "
        "and normal/. Cite the dataset and the GraphTunnel paper (IEEE 10636232); raw data is not redistributed.",
        "- Lab benign: Sysmon Event ID 22 from one Windows lab VM, NAT, no attack code, automated browsing sessions "
        "(round 1..15), 2026-12-07..14. Own data.",
        f"- Split: positives by tool family, negatives by registered domain (both sources together) 70/15/15, seed "
        f"{split_man['negatives']['seed']}, assignment sha256 `{split_man['assignment_sha256']}`.",
        f"- www rule: `{args.www_rule}`: {WWW_RULE_TEXT[args.www_rule]}",
        f"- Positive filter: min_pos_sub_len = {args.min_pos_sub_len} "
        + ("(positives with len(sub) <= N dropped after the www rule, all positive sets; benign untouched; "
           "label 1 = data-carrying tunnel queries only, DECISIONS 2026-12-21)" if args.min_pos_sub_len else "(off)"),
        "",
        "| split | source | label | rows |", "|---|---|---|---|",
        *[f"| {k.split('|')[0]} | {k.split('|')[1]} | {k.split('|')[2]} | {n} |" for k, n in sorted(counts.items())
          if k.split('|')[0] in ("train", "val", "test")],
        "",
        "## Hyperparameters (grouped CV on train, by mean recall at FPR <= 1%; PR-AUC secondary)",
        f"`{best['params']}`, random_state={args.seed}; CV recall@FPR1% {best['cv_recall_at_fpr1_mean']:.4f} +- "
        f"{best['cv_recall_at_fpr1_std']:.4f}; CV PR-AUC {best['cv_pr_auc_mean']:.4f} +- {best['cv_pr_auc_std']:.4f}",
        "",
        "Per held-out family (grouped CV on train, per-fold threshold at FPR 1% on that fold's benign): " + ", ".join(
            f"{f['held_out_family']} recall {f['recall_at_fpr1']:.4f} / PR-AUC {f['pr_auc']:.4f}" for f in best["folds"]),
        "",
        "## Thresholds (validation)",
        f"- t_med = {v['t_med']:.4f} (lowest with FPR <= 1%): recall {v['at_t_med']['recall']:.4f}, "
        f"FPR {v['at_t_med']['fpr']:.4f}, precision {v['at_t_med']['precision']:.4f}",
        f"- t_high = {v['t_high']:.4f} (lowest with precision >= 0.95): recall {v['at_t_high']['recall']:.4f}, "
        f"FPR {v['at_t_high']['fpr']:.4f}, precision {v['at_t_high']['precision']:.4f}",
        "",
        "Information only (validation design undecided), thresholds from pooled out-of-fold grouped-CV scores on train: "
        f"t_med_oof = {results['oof_thresholds_info_only']['t_med_oof']:.4g}, "
        f"t_high_oof = {results['oof_thresholds_info_only']['t_high_oof']:.4g}, "
        f"t_high at assumed prevalence 1:100 = {results['oof_thresholds_info_only']['t_high_prev_1_in_100']:.4g}.",
        "",
        "## Validation metrics",
        f"- PR-AUC {v['overall']['pr_auc']:.4f}, ROC-AUC {v['overall']['roc_auc']:.4f} "
        f"(validation positives = one unseen tool family, dnspot)",
        *[f"- {k}: n_neg {x['n_neg']}, FPR@t_med {x['fpr_at_t_med']:.4f}, ROC-AUC {x['roc_auc']:.4f}" for k, x in pbs.items()],
        "",
        "## Feature importances (impurity based)",
        *[f"- {k}: {val:.4f}" for k, val in list(importances.items())],
        "",
        "## Baselines on the same validation set",
        *[f"- {k}: PR-AUC {b['val'].get('overall', {}).get('pr_auc', float('nan')):.4f}, "
          f"recall@t_med {b['val']['at_t_med']['recall']:.4f}, FPR@t_med {b['val']['at_t_med']['fpr']:.4f}"
          for k, b in base.items()],
        "",
        "## Known limitations",
        *[f"- {x}" for x in KNOWN_LIMITATIONS],
        "",
    ]
    return manifest, "\n".join(lines)


WWW_RULE_TEXT = {
    "drop_and_strip": "benign rows whose sub is exactly 'www' are dropped and one trailing 'www' label is stripped "
                      "from GraphTunnel tunnel subs before features, in every split (train/val/test/test_unknown/"
                      "robustness); stripped rows whose sub becomes empty are dropped; dedupe after the transform.",
    "keep": "no www transform (DM-4 run 1).",
    "drop_bare_www_neg": "bare-'www' benign rows dropped at load from the run-1 assignments; tunnel subs unchanged.",
}

KNOWN_LIMITATIONS = [
    "Positives are 5 tool families in one dataset, all under one registered domain (ggy666.tk); their subs end in the "
    "label 'www' (a capture-setup artifact). The drop_and_strip rule removes it for training; models trained with "
    "'keep' learned it as a shortcut (docs/reports/DM-4_training_report.md).",
    "Validation positives are a single unseen family (dnspot); numbers for other unseen tools may differ (test_unknown is DM-5).",
    "GraphTunnel benign (normal/) is a domain crawler: ~77% of its usable subs are exactly 'www'.",
    "Lab benign comes from a single lab machine and is browser-heavy (msedge.exe ~99.6% of unique qnames); "
    "Edge built-in DNS/DoH was disabled for the collection, so its names went through the OS resolver.",
    "CR-001 (non-ASCII bytes in qnames) is still pending; iodine rows with raw bytes were kept unescaped.",
    "Upper/lower case is removed by contract 7.1 normalization, which discards a cue used by some tunnel tools.",
    "Class balance in train/val (~75% positives) is unlike real networks; hypothetical precision at low prevalence is a calculation only.",
    "Per-query model (M1) only; no time-window behaviour.",
    "Models with suffix _dc were trained on data-carrying positives only (len(sub) > 10 after the www rule): short "
    "tunnel control/polling queries (e.g. tuns r1/r2/creset, iodine 8-char polls) are not detected per query by design "
    "and are left to window (M2) behaviour (DECISIONS 2026-12-21).",
]


if __name__ == "__main__":
    raise SystemExit(main())
