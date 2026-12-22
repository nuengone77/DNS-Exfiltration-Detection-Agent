"""DM-4c: retrain with synthetic positives (training only; nothing is frozen for test).

Data: data/processed/split_assignments_syn.parquet (ml/synthetic.py), loaded with ml.train.load_pool
(train/val only; the held-out synthetic profiles, test, test_unknown and robustness are refused).

Validation design (coordinator, DECISIONS 2026-12-21 DM-4c): leave-one-group-out CV on TRAIN over all
positive groups = 4 GraphTunnel families + 12 synthetic profiles (16 folds); each fold also holds out one
of 16 registered-domain folds of benign (ml.train.cv_folds); threshold per fold on that fold's benign at
FPR <= 1%. dnspot stays in validation for continuity only.

Selection: mean recall at FPR <= 1% over the 16 held-out groups (ties -> PR-AUC), same RF grid as the dc
run; worst-group recall reported. B-LR / B-GBM: same metric.
Thresholds: t_med = lowest t with FPR <= 1% on the POOLED OUT-OF-FOLD benign scores (17,664 rows, 16 fold
models); the validation-based value is reported too. t_high = DECISIONS rule (OOF, precision >= 0.95 at
1:100, pi = 1/101).

The "spent set" scores (test_unknown, wildcard) are computed LAST, after the model is saved, and are
information only.

CLI: .venv/Scripts/python -m ml.train_syn --date 20261221
"""

from __future__ import annotations

import argparse
import json
import random
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from eval.metrics import (at_threshold, precision_at_prevalence, prior_from_odds, ranking_metrics,
                          select_t_high_prevalence, select_t_med)
from features.build import build_feature_frame, feature_matrix
from features.lexical import FEATURE_NAMES, FEATURE_SPEC_VERSION
from ml.synthetic import (DEFAULT_OUT_SYN, HOLDOUT_PROFILES, SYN_SOURCE, file_sha256, strip_meta)
from ml.train import (RF_GRID, SRC_GT_BENIGN, SRC_LAB_BENIGN, _json_default, cv_folds, fold_recall_at_fpr,
                      grid_search, library_versions, load_pool, make_rf, pick_best, save_model, val_report)

RESULTS = Path("results/dm4c")
DC_MODEL = Path("models/rf_fs1.0_20261221_dc")
LC_FRACTIONS = (0.0, 0.25, 0.5, 1.0)
LC_REPEATS = 3
PRIOR = prior_from_odds(100)


def feats(qnames) -> np.ndarray:
    return feature_matrix(build_feature_frame(pd.DataFrame({"qname": list(qnames)}))).to_numpy(dtype=float)


def worst(folds_res: list[dict]) -> dict:
    w = min(folds_res, key=lambda f: f["recall_at_fpr1"])
    return {"group": w["held_out_family"], "recall_at_fpr1": w["recall_at_fpr1"]}


def fold_metrics(y, s, src):
    t, rec, fpr = fold_recall_at_fpr(y, s)
    neg = y == 0
    f = lambda m: float((s[m] >= t).mean()) if m.any() else float("nan")
    return {"t_fpr1": t, "recall_at_fpr1": rec, "fpr": fpr, **ranking_metrics(y, s),
            "fpr_gt_benign": f(neg & (src == SRC_GT_BENIGN)), "fpr_lab_benign": f(neg & (src == SRC_LAB_BENIGN))}


def syn_fraction_mask(mtr: pd.DataFrame, frac: float, rep: int, seed: int) -> np.ndarray:
    """Rows of the training pool kept when only `frac` of each synthetic profile's capped rows is used."""
    is_syn = (mtr["source"] == SYN_SOURCE).to_numpy()
    keep = ~is_syn
    if frac >= 1.0:
        return np.ones(len(mtr), bool)
    if frac <= 0.0:
        return keep
    keep = keep.copy()
    for i, p in enumerate(sorted(mtr.loc[is_syn, "profile_id"].unique())):
        idx = np.nonzero(is_syn & (mtr["profile_id"] == p).to_numpy())[0]
        rng = np.random.default_rng(seed + 1000 * rep + 7 * i + int(frac * 100))
        keep[rng.choice(idx, size=int(round(frac * len(idx))), replace=False)] = True
    return keep


def logo_eval(make, Xtr, ytr, mtr, folds, train_mask=None) -> dict:
    """LOGO CV over all positive groups; the training side may be restricted by train_mask (test side never)."""
    src = mtr["source"].to_numpy()
    per = []
    for a, b, g in folds:
        a2 = a if train_mask is None else a[train_mask[a]]
        s = make().fit(Xtr[a2], ytr[a2]).predict_proba(Xtr[b])[:, 1]
        per.append({"held_out_family": g, **fold_metrics(ytr[b], s, src[b])})
    rc = [p["recall_at_fpr1"] for p in per]
    gt = [p["recall_at_fpr1"] for p in per if not p["held_out_family"].startswith("syn:")]
    sy = [p["recall_at_fpr1"] for p in per if p["held_out_family"].startswith("syn:")]
    return {"mean_recall_at_fpr1": float(np.mean(rc)), "worst": worst(per),
            "mean_recall_graphtunnel_groups": float(np.mean(gt)), "mean_recall_synthetic_groups": float(np.mean(sy)),
            "mean_fpr_gt_benign": float(np.mean([p["fpr_gt_benign"] for p in per])),
            "mean_fpr_lab_benign": float(np.mean([p["fpr_lab_benign"] for p in per])),
            "mean_pr_auc": float(np.mean([p["pr_auc"] for p in per])), "folds": per}


# ----------------------------------------------------------------- artifact checks
def check_source_classifier(Xtr, mtr, seed, log) -> dict:
    """(a) synthetic vs GraphTunnel positives on the 16 features; grouped 4-fold (1 GT family + 3 profiles each)."""
    from sklearn.ensemble import RandomForestClassifier
    pos = (mtr["label"] == 1).to_numpy()
    X = Xtr[pos]
    m = mtr[pos].reset_index(drop=True)
    y = (m["source"] == SYN_SOURCE).to_numpy().astype(int)
    gt_f = sorted(m.loc[y == 0, "tool_family"].unique())
    sy_f = sorted(m.loc[y == 1, "tool_family"].unique())
    fold_of = {f: i for i, f in enumerate(gt_f)}
    fold_of.update({f: i % len(gt_f) for i, f in enumerate(sy_f)})
    fo = m["tool_family"].map(fold_of).to_numpy()
    aucs = []
    for k in range(len(gt_f)):
        te = fo == k
        clf = RandomForestClassifier(n_estimators=200, max_depth=10, class_weight="balanced", random_state=seed,
                                     n_jobs=-1).fit(X[~te], y[~te])
        aucs.append({"held_out": [f for f, i in fold_of.items() if i == k],
                     **ranking_metrics(y[te], clf.predict_proba(X[te])[:, 1])})
    clf = RandomForestClassifier(n_estimators=200, max_depth=10, class_weight="balanced", random_state=seed,
                                 n_jobs=-1).fit(X, y)
    imp = sorted(zip(FEATURE_NAMES, map(float, clf.feature_importances_)), key=lambda kv: -kv[1])
    med = {f: {"graphtunnel_pos_median": float(np.median(X[y == 0][:, j])), "synthetic_median": float(np.median(X[y == 1][:, j]))}
           for f, j in ((f, FEATURE_NAMES.index(f)) for f, _ in imp[:5])}
    out = {"grouped_cv_roc_auc_mean": float(np.mean([a["roc_auc"] for a in aucs])), "folds": aucs,
           "top_importances": dict(imp[:6]), "medians_of_top_features": med}
    log(f" (a) synthetic-vs-GraphTunnel classifier: grouped-CV ROC-AUC {out['grouped_cv_roc_auc_mean']:.4f}")
    return out


def probe_structure(params, seed, Xtr, ytr, mtr, folds, final_model, t_med, mva, log) -> dict:
    """(b) does the model key on generator structure? fold models (profile held out) score the profile's names
    as-is / with seq-session-counter labels removed / randomized; final model scores validation benign with a
    fake '.0', a session-like label, or both appended."""
    out = {"synthetic_meta_labels": {}, "benign_append": {}}
    rng = random.Random(seed)
    src = mtr["source"].to_numpy()
    for a, b, g in folds:
        if not g.startswith("syn:"):
            continue
        m = make_rf(params, seed).fit(Xtr[a], ytr[a])
        s_b = m.predict_proba(Xtr[b])[:, 1]
        t_fold = fold_recall_at_fpr(ytr[b], s_b)[0]
        pm = mtr.iloc[b][(ytr[b] == 1)]
        s_orig = s_b[ytr[b] == 1]
        res = {"n": int(len(pm)), "t_fold": t_fold}
        for mode in ("remove", "randomize"):
            subs = [strip_meta(sb, pid, mode, rng) for sb, pid in zip(pm["sub"], pm["profile_id"])]
            s_mod = m.predict_proba(feats([f"{x}.{rd}" for x, rd in zip(subs, pm["registered_domain"])]))[:, 1]
            res[mode] = {"recall_at_t_fold_before": float((s_orig >= t_fold).mean()),
                         "recall_at_t_fold_after": float((s_mod >= t_fold).mean()),
                         "recall_at_t_med_before": float((s_orig >= t_med).mean()),
                         "recall_at_t_med_after": float((s_mod >= t_med).mean()),
                         "mean_score_before": float(s_orig.mean()), "mean_score_after": float(s_mod.mean())}
        out["synthetic_meta_labels"][g] = res
        log(f"  (b) {g}: recall@t_fold as-is {res['remove']['recall_at_t_fold_before']:.3f}, meta removed "
            f"{res['remove']['recall_at_t_fold_after']:.3f}, randomized {res['randomize']['recall_at_t_fold_after']:.3f}")
    neg = mva[mva["label"] == 0]
    s0 = final_model.predict_proba(feats(neg["qname"]))[:, 1]
    alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"
    sess = lambda: "".join(rng.choice(alphabet) for _ in range(8))
    for name, fn in (("append_dot_0", lambda x: f"{x}.0"), ("append_session_label", lambda x: f"{x}.{sess()}"),
                     ("append_dot_0_and_session", lambda x: f"{x}.0.{sess()}")):
        q = [f"{fn(sb)}.{rd}" for sb, rd in zip(neg["sub"], neg["registered_domain"])]
        s1 = final_model.predict_proba(feats(q))[:, 1]
        r = {"n": int(len(neg)), "flagged_at_t_med_before": float((s0 >= t_med).mean()),
             "flagged_at_t_med_after": float((s1 >= t_med).mean())}
        for srcn in (SRC_GT_BENIGN, SRC_LAB_BENIGN):
            mk = (neg["source"] == srcn).to_numpy()
            r[f"after_{srcn}"] = float((s1[mk] >= t_med).mean())
        out["benign_append"][name] = r
        log(f"  (b) val benign {name}: flagged {r['flagged_at_t_med_before']:.4f} -> {r['flagged_at_t_med_after']:.4f}")
    return out


def learning_curve(params, seed, Xtr, ytr, mtr, folds, log) -> dict:
    """(e) 0/25/50/100% of the synthetic cap in training; held-out side always complete."""
    rows = []
    for frac in LC_FRACTIONS:
        reps = [0] if frac in (0.0, 1.0) else list(range(1, LC_REPEATS + 1))
        for rep in reps:
            mask = syn_fraction_mask(mtr, frac, rep, seed)
            r = logo_eval(lambda: make_rf(params, seed), Xtr, ytr, mtr, folds, mask)
            rows.append({"fraction": frac, "repeat": rep, "synthetic_train_rows": int((mask & (mtr.source == SYN_SOURCE).to_numpy()).sum()),
                         **{k: v for k, v in r.items() if k != "folds"},
                         "per_group": {f["held_out_family"]: f["recall_at_fpr1"] for f in r["folds"]}})
            log(f"  (e) frac={frac} rep={rep} mean={r['mean_recall_at_fpr1']:.4f} worst={r['worst']} "
                f"gt={r['mean_recall_graphtunnel_groups']:.4f} syn={r['mean_recall_synthetic_groups']:.4f}")
    df = pd.DataFrame([{k: v for k, v in r.items() if k not in ("per_group", "worst")} | {"worst_recall": r["worst"]["recall_at_fpr1"]}
                       for r in rows])
    agg = df.groupby("fraction")[["mean_recall_at_fpr1", "worst_recall", "mean_recall_graphtunnel_groups",
                                  "mean_recall_synthetic_groups", "mean_fpr_gt_benign", "mean_fpr_lab_benign"]].agg(["mean", "std"])
    agg.columns = [f"{a}_{b}" for a, b in agg.columns]
    return {"runs": rows, "by_fraction": agg.reset_index().to_dict(orient="records")}


# ----------------------------------------------------------------- spent set (LAST)
def spent_set(model, t_med, t_high, split_file: Path) -> dict:
    a = pd.read_parquet(split_file, columns=["qname", "label", "split", "tool_family", "source"])
    out = {"WARNING": "spent set, not an unbiased estimate: test_unknown and robustness were already used in DM-5; "
                      "computed after the model and thresholds were saved; did not influence any choice",
           "t_med": t_med, "t_high": t_high, "test_unknown": {}, "wildcard": {}}
    tu = a[(a.split == "test_unknown") & (a.label == 1)]
    s = model.predict_proba(feats(tu["qname"]))[:, 1]
    for f in sorted(tu["tool_family"].unique()):
        mk = (tu["tool_family"] == f).to_numpy()
        out["test_unknown"][f] = {"n": int(mk.sum()), "recall_t_med": float((s[mk] >= t_med).mean()),
                                  "recall_t_high": float((s[mk] >= t_high).mean())}
    w = a[(a.split == "robustness") & (a.label == 0)]
    sw = model.predict_proba(feats(w["qname"]))[:, 1]
    out["wildcard"] = {"n": int(len(w)), "fpr_t_med": float((sw >= t_med).mean()), "fpr_t_high": float((sw >= t_high).mean())}
    ce = a[(a.split == "robustness") & (a.label == 1)]
    sc = model.predict_proba(feats(ce["qname"]))[:, 1]
    out["crossEndPoint"] = {"n": int(len(ce)), "recall_t_med": float((sc >= t_med).mean()),
                            "recall_t_high": float((sc >= t_high).mean())}
    dm5 = json.loads(Path("results/dm5/dm5_test_results.json").read_text(encoding="utf-8"))
    out["dm5_dc_model_for_comparison"] = {
        "t_med": dm5["main"]["thresholds"]["t_med"], "t_high": dm5["main"]["thresholds"]["t_high"],
        "test_unknown": {f: {"recall_t_med": v["t_med"]["rate"], "recall_t_high": v["t_high"]["rate"]}
                         for f, v in dm5["main"]["families"].items()},
        "wildcard": {"fpr_t_med": dm5["robustness"]["benign"]["wildcard"]["t_med"]["rate"],
                     "fpr_t_high": dm5["robustness"]["benign"]["wildcard"]["t_high"]["rate"]},
        "crossEndPoint": {"recall_t_med": dm5["robustness"]["families"]["crossEndPoint(AndIodine)"]["t_med"]["rate"],
                          "recall_t_high": dm5["robustness"]["families"]["crossEndPoint(AndIodine)"]["t_high"]["rate"]}}
    return out


# ----------------------------------------------------------------- main
def main(argv=None) -> int:
    import joblib
    from ml import baselines
    ap = argparse.ArgumentParser()
    ap.add_argument("--assign", type=Path, default=DEFAULT_OUT_SYN)
    ap.add_argument("--seed", type=int, default=1234)
    ap.add_argument("--date", default=datetime.now().strftime("%Y%m%d"))
    ap.add_argument("--reuse-grid", action="store_true", help="reuse results/dm4c/rf_grid.json if present")
    args = ap.parse_args(argv)
    RESULTS.mkdir(parents=True, exist_ok=True)
    log = lambda m: print(m, flush=True)
    T0 = time.perf_counter()
    split_man = json.loads(Path(str(args.assign).replace("split_assignments", "split_manifest")).with_suffix(".json")
                           .read_text(encoding="utf-8"))
    meta, Xdf = load_pool(args.assign, www_rule=split_man["www_rule"], min_pos_sub_len=split_man["min_pos_sub_len"])
    assert not meta["profile_id"].isin(HOLDOUT_PROFILES).any(), "held-out profile loaded"
    X = Xdf.to_numpy(dtype=float)
    y = meta["label"].to_numpy()
    tr, va = (meta["split"] == "train").to_numpy(), (meta["split"] == "val").to_numpy()
    mtr, mva = meta[tr].reset_index(drop=True), meta[va].reset_index(drop=True)
    Xtr, Xva, ytr, yva = X[tr], X[va], y[tr], y[va]
    log(f"train {len(mtr)} (pos {ytr.sum()}: GT {(mtr.source == 'graphtunnel_tunnel').sum()}, syn "
        f"{(mtr.source == SYN_SOURCE).sum()}; neg {(ytr == 0).sum()}), val {len(mva)}")
    folds = cv_folds(mtr, args.seed)
    log(f"{len(folds)} LOGO folds: {[f for _, _, f in folds]}")

    gp = RESULTS / "rf_grid.json"
    if args.reuse_grid and gp.exists():
        rf_res = json.loads(gp.read_text(encoding="utf-8"))
        log(f"reused {gp}")
    else:
        log("RF grid (LOGO over 16 groups):")
        rf_res = grid_search(lambda p: make_rf(p, args.seed), RF_GRID, Xtr, ytr, folds, log)
        gp.write_text(json.dumps(rf_res, indent=1, default=_json_default), encoding="utf-8")
    for r in rf_res:
        r["worst"] = worst(r["folds"])
    best = pick_best(rf_res)
    params = best["params"]
    log(f"best RF {params} mean={best['cv_recall_at_fpr1_mean']:.4f} worst={best['worst']}")

    # thresholds from pooled OOF benign + OOF t_high
    oof = np.full(len(ytr), np.nan)
    for a, b, _ in folds:
        oof[b] = make_rf(params, args.seed).fit(Xtr[a], ytr[a]).predict_proba(Xtr[b])[:, 1]
    assert not np.isnan(oof).any()
    t_med_oof = select_t_med(ytr, oof, 0.01)
    t_high = select_t_high_prevalence(ytr, oof, PRIOR, 0.95)
    rf = make_rf(params, args.seed).fit(Xtr, ytr)
    s_va = rf.predict_proba(Xva)[:, 1]
    t_med_val = select_t_med(yva, s_va, 0.01)
    t_med = t_med_oof
    log(f"t_med_oof={t_med_oof:.6g} t_med_val={t_med_val:.6g} t_high_oof={t_high:.6g}")
    fam, src = mtr["tool_family"].to_numpy(), mtr["source"].to_numpy()

    def oof_at(t):
        r = at_threshold(ytr, oof, t)
        r["precision_at_1_in_100"] = precision_at_prevalence(r["recall"], r["fpr"], PRIOR)
        r["recall_per_group"] = {f: float((oof[(ytr == 1) & (fam == f)] >= t).mean()) for f in sorted(set(fam[ytr == 1]))}
        r["fpr_gt_benign"] = float((oof[(ytr == 0) & (src == SRC_GT_BENIGN)] >= t).mean())
        r["fpr_lab_benign"] = float((oof[(ytr == 0) & (src == SRC_LAB_BENIGN)] >= t).mean())
        return r

    rf_val = val_report(mva, s_va, t_med=t_med, t_high=t_high)
    rf_val_tval = val_report(mva, s_va, t_med=t_med_val, t_high=t_high)
    importances = dict(sorted(zip(FEATURE_NAMES, map(float, rf.feature_importances_)), key=lambda kv: -kv[1]))
    dc_man = json.loads((DC_MODEL / "manifest.json").read_text(encoding="utf-8"))

    log("baselines (same LOGO folds, same metric):")
    base = baselines.run_all(Xtr, ytr, Xva, mva, folds, args.seed, log)
    for k in ("B-LR", "B-GBM"):
        base[k]["worst"] = worst(base[k]["cv_folds_best"])
        base[k]["per_group"] = {f["held_out_family"]: f["recall_at_fpr1"] for f in base[k]["cv_folds_best"]}

    log("artifact checks:")
    dc_params = {k: v for k, v in dc_man["hyperparameters"].items() if k != "random_state"}
    checks = {
        "a_source_classifier": check_source_classifier(Xtr, mtr, args.seed, log),
        "b_structure_probe": probe_structure(params, args.seed, Xtr, ytr, mtr, folds, rf, t_med, mva, log),
        "c_per_source_fpr_at_t_med": {"oof_train": {"gt": oof_at(t_med)["fpr_gt_benign"], "lab": oof_at(t_med)["fpr_lab_benign"]},
                                      "val": {k: rf_val["per_benign_source"][k]["fpr_at_t_med"] for k in (SRC_GT_BENIGN, SRC_LAB_BENIGN)}},
        "d_importances": {"syn": importances, "dc": dc_man["feature_importances"]},
        "e_learning_curve": learning_curve(params, args.seed, Xtr, ytr, mtr, folds, log),
    }
    # dc comparison on the same 16 folds: dc hyperparameters, no synthetic rows in training
    log("dc-style comparison (dc params, 0% synthetic) on the 16 LOGO folds:")
    dc_logo = logo_eval(lambda: make_rf(dc_params, args.seed), Xtr, ytr, mtr, folds,
                        syn_fraction_mask(mtr, 0.0, 0, args.seed))
    log(f"  mean={dc_logo['mean_recall_at_fpr1']:.4f} worst={dc_logo['worst']}")
    # frozen dc model on the synthetic training profiles (never seen by it): positives only
    dc_model = joblib.load(DC_MODEL / "model.joblib") if file_sha256(DC_MODEL / "model.joblib") == dc_man["model_sha256"] else None
    dc_on_syn = {}
    if dc_model is not None:
        sm = (mtr.source == SYN_SOURCE).to_numpy()
        s_dc = dc_model.predict_proba(Xtr[sm])[:, 1]
        for p in sorted(mtr.loc[sm, "tool_family"].unique()):
            mk = (mtr.loc[sm, "tool_family"] == p).to_numpy()
            dc_on_syn[p] = {"recall_at_dc_t_med": float((s_dc[mk] >= dc_man["thresholds"]["t_med"]).mean()),
                            "recall_at_dc_t_high": float((s_dc[mk] >= dc_man["thresholds"]["t_high"]).mean())}

    results = {
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "assignment_sha256": split_man["assignment_sha256"], "seed": args.seed,
        "rows": {"train_pos_gt": int((mtr.source == "graphtunnel_tunnel").sum()), "train_pos_syn": int((mtr.source == SYN_SOURCE).sum()),
                 "train_neg": int((ytr == 0).sum()), "val_pos": int(yva.sum()), "val_neg": int((yva == 0).sum())},
        "train_rows_by_group": {str(k): int(v) for k, v in mtr[mtr.label == 1]["tool_family"].value_counts().sort_index().items()},
        "folds": [{"held_out": f, "n_test": int(len(b))} for _, b, f in folds],
        "rf_grid": rf_res, "rf_best": best,
        "thresholds": {"t_med_used": t_med, "t_med_source": "pooled OOF benign (train, 16 fold models)",
                       "t_med_oof": t_med_oof, "t_med_val": t_med_val, "t_high_oof_prev_1_in_100": t_high},
        "oof_at_t_med": oof_at(t_med), "oof_at_t_med_val": oof_at(t_med_val), "oof_at_t_high": oof_at(t_high),
        "oof_ranking": ranking_metrics(ytr, oof),
        "rf_val_at_t_med_oof": rf_val, "rf_val_at_t_med_val": rf_val_tval, "rf_importances": importances,
        "baselines": base, "artifact_checks": checks, "dc_style_logo_same_folds": dc_logo,
        "frozen_dc_model_on_synthetic_train_profiles": dc_on_syn,
    }
    model_id = f"rf_fs{FEATURE_SPEC_VERSION}_{args.date}_syn"
    manifest, card = build_manifest_and_card(model_id, params, best, results, split_man, args, importances, dc_man)
    saved = save_model(rf, model_id, manifest, card)
    results["saved_model"] = {"model_id": model_id, "model_sha256": saved["model_sha256"], "model_bytes": saved["model_bytes"]}
    (RESULTS / "dm4c_results.json").write_text(json.dumps(results, indent=1, default=_json_default), encoding="utf-8")
    log(f"saved models/{model_id}/ and {RESULTS / 'dm4c_results.json'}")

    # LAST: spent set, information only
    log("spent set (information only):")
    sp = spent_set(rf, t_med, t_high, args.assign)
    (RESULTS / "dm4c_spent_set_info_only.json").write_text(json.dumps(sp, indent=1, default=_json_default), encoding="utf-8")
    log(json.dumps({k: sp[k] for k in ("test_unknown", "wildcard", "crossEndPoint")}))
    log(f"total {time.perf_counter() - T0:.0f}s")
    return 0


def build_manifest_and_card(model_id, params, best, results, split_man, args, importances, dc_man):
    th = results["thresholds"]
    v = results["rf_val_at_t_med_oof"]
    warnings = []
    if th["t_med_val"] != th["t_med_oof"]:
        warnings.append(f"t_med is taken from pooled out-of-fold benign scores ({th['t_med_oof']:.4g}); the validation-"
                        f"based value would be {th['t_med_val']:.4g}. Validation positives (dnspot) are trivial, and the "
                        "OOF benign set is ~4.7x larger than the validation benign set.")
    warnings.append("NOT frozen for test. The held-out synthetic profiles and a NEW benign set are evaluated later, once.")
    warnings.append("Synthetic positives come from a lab generator that does not replicate any real tool; see the "
                    "artifact checks in docs/reports/DM-4c_synthetic_report.md.")
    manifest = {
        "model_id": model_id,
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "algorithm": "RandomForestClassifier",
        "feature_spec_version": FEATURE_SPEC_VERSION, "feature_names": list(FEATURE_NAMES),
        "thresholds": {"t_med": th["t_med_used"], "t_high": th["t_high_oof_prev_1_in_100"]},
        "threshold_rule": "t_med = lowest threshold with FPR <= 1% on pooled out-of-fold benign scores of the LOGO CV "
                          "on train (DM-4c, coordinator 2026-12-21; validation-based value reported); t_high = lowest "
                          "threshold with precision >= 0.95 at prevalence 1:100 (pi = 1/101) on pooled OOF scores "
                          "(DECISIONS 2026-12-21); predict positive if p >= t",
        "thresholds_detail": th,
        "hyperparameters": {**params, "random_state": args.seed},
        "hyperparameter_selection": {
            "method": "leave-one-group-out CV on train over 16 positive groups (4 GraphTunnel families + 12 synthetic "
                      "profiles), threshold per fold on that fold's benign at FPR <= 1%; mean recall (ties -> PR-AUC)",
            "decision": "DECISIONS 2026-12-21 'Retrain with synthetic positives (DM-4c)'", "grid": RF_GRID,
            "cv_recall_at_fpr1_mean": best["cv_recall_at_fpr1_mean"], "worst_group": best["worst"],
            "cv_pr_auc_mean": best["cv_pr_auc_mean"],
            "per_group": {f["held_out_family"]: f["recall_at_fpr1"] for f in best["folds"]}},
        "training_data": [
            {"name": "GraphTunnel-DNS-Tunnel-Datasets (train families, www rule + data-carrying filter)",
             "rows_train_pos": results["rows"]["train_pos_gt"], "license_note": "no redistribution; cite dataset + IEEE 10636232"},
            {"name": "lab_benign (Sysmon EID 22, own lab VM, benign only)", "license_note": "own data, not redistributed"},
            {"name": "synthetic positives from sim/exfil_sim.py (offline, dummy payloads, .test zones)",
             "generator_version": split_man["generator"]["version"], "generator_script_sha256": split_man["generator"]["script_sha256"],
             "sample_file_sha256": split_man["synthetic_sample"]["sha256"], "seed": split_man["synthetic_sample"]["seed"],
             "params": split_man["synthetic_sample"]["params"], "cap": split_man["cap"],
             "rows_train_pos": results["rows"]["train_pos_syn"]},
        ],
        "held_out_synthetic": {"profiles": list(HOLDOUT_PROFILES), "seed": split_man["holdout"]["seed"],
                               "file_sha256": split_man["holdout"]["sha256"], "rows": split_man["holdout_by_profile"],
                               "status": "never used in DM-4c; to be evaluated once with a new benign set"},
        "split": {"file": str(args.assign).replace("\\", "/"), "file_sha256": file_sha256(args.assign),
                  "assignment_sha256": split_man["assignment_sha256"],
                  "based_on_dc_assignment_sha256": split_man["based_on"]["assignment_sha256"],
                  "www_rule": split_man["www_rule"], "min_pos_sub_len": split_man["min_pos_sub_len"]},
        "class_counts_per_split_and_source": split_man["counts"],
        "validation_metrics_dnspot_continuity": {"pr_auc": v["overall"]["pr_auc"], "at_t_med": v["at_t_med"],
                                                 "at_t_high": v["at_t_high"],
                                                 "per_benign_source": v["per_benign_source"]},
        "oof_metrics": {"at_t_med": results["oof_at_t_med"], "at_t_high": results["oof_at_t_high"],
                        "ranking": results["oof_ranking"]},
        "feature_importances": importances,
        "feature_importances_dc_model": dc_man["feature_importances"],
        "warnings": warnings,
        "test_split_used": False, "frozen": None,
        "library_versions": library_versions(),
        "source_sha256": {p: file_sha256(Path(p)) for p in ("ml/train_syn.py", "ml/synthetic.py", "ml/train.py",
                                                             "ml/split.py", "ml/baselines.py", "eval/metrics.py",
                                                             "features/lexical.py", "features/build.py",
                                                             "common/domain.py", "sim/exfil_sim.py")},
        "known_limitations": [
            "Synthetic positives are generator names, not real tools; profiles are a coverage set (label length 8-63, 1-4 data labels).",
            "Positive groups are 4 GraphTunnel families + 12 synthetic profiles; benign is unchanged from the dc split.",
            "test, test_unknown and robustness were spent in DM-5; any number on them for this model is information only.",
            "Per-query model (M1); short control/polling queries (<= 10 chars) are not positives by design.",
            "Upper/lower case is removed by contract 7.1 normalization.",
        ],
    }
    pg = manifest["hyperparameter_selection"]["per_group"]
    lines = [
        f"# Model card: {model_id}", "",
        "Random Forest, one DNS query name at a time (M1), trained with GraphTunnel tunnel families plus synthetic "
        "positives from the offline lab generator (sim/exfil_sim.py). NOT frozen; no test set used.", "",
        "## WARNINGS", *[f"- {w}" for w in warnings], "",
        "## Files",
        "- model.joblib sha256 `{{MODEL_SHA256}}` ({{MODEL_BYTES}} bytes). joblib is pickle: verify the hash before loading.",
        f"- scikit-learn {library_versions()['scikit-learn']} must be used to load it.", "",
        "## Inputs", "The 16 lexical features of contract 7.2 (FEATURE_SPEC_VERSION 1.0) from the subdomain only.", "",
        "## Training data",
        f"- GraphTunnel train families: {results['rows']['train_pos_gt']} positives (www rule + data-carrying filter).",
        f"- Synthetic: {results['rows']['train_pos_syn']} positives from 12 generator profiles (G-1.0, seed "
        f"{split_man['synthetic_sample']['seed']}, sample sha256 `{split_man['synthetic_sample']['sha256']}`), "
        f"capped at {split_man['cap']['per_profile_cap']} per profile.",
        f"- Benign: {results['rows']['train_neg']} rows (GraphTunnel benign + lab benign), unchanged from the dc split.",
        f"- Held out (never used): {', '.join(HOLDOUT_PROFILES)} regenerated with seed {split_man['holdout']['seed']} "
        f"(sha256 `{split_man['holdout']['sha256']}`).",
        f"- Split assignment sha256 `{split_man['assignment_sha256']}`.", "",
        "## Hyperparameters (LOGO CV over 16 positive groups, mean recall at FPR <= 1%)",
        f"`{params}`, random_state={args.seed}; mean {best['cv_recall_at_fpr1_mean']:.4f}, worst group "
        f"{best['worst']['group']} {best['worst']['recall_at_fpr1']:.4f}, PR-AUC {best['cv_pr_auc_mean']:.4f}", "",
        "Per held-out group: " + ", ".join(f"{g} {r:.3f}" for g, r in pg.items()), "",
        "## Thresholds (not frozen)",
        f"- t_med = {th['t_med_used']:.4g} (FPR <= 1% on pooled OOF benign); validation-based value {th['t_med_val']:.4g}.",
        f"- t_high = {th['t_high_oof_prev_1_in_100']:.4g} (OOF, precision >= 0.95 at 1:100).",
        f"- OOF at t_med: recall {results['oof_at_t_med']['recall']:.4f}, FPR {results['oof_at_t_med']['fpr']:.4f} "
        f"(GT {results['oof_at_t_med']['fpr_gt_benign']:.4f}, lab {results['oof_at_t_med']['fpr_lab_benign']:.4f}).",
        f"- Validation (dnspot, continuity) at t_med: recall {v['at_t_med']['recall']:.4f}, FPR {v['at_t_med']['fpr']:.4f} "
        f"(GT {v['per_benign_source'][SRC_GT_BENIGN]['fpr_at_t_med']:.4f}, lab {v['per_benign_source'][SRC_LAB_BENIGN]['fpr_at_t_med']:.4f}).", "",
        "## Feature importances (impurity based)", *[f"- {k}: {x:.4f}" for k, x in importances.items()], "",
        "## Known limitations", *[f"- {x}" for x in manifest["known_limitations"]], "",
    ]
    return manifest, "\n".join(lines)


if __name__ == "__main__":
    raise SystemExit(main())
