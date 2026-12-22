"""DM-4 analyses on TRAIN/VALIDATION only (never test): the 'www' artifact, the benign
learning curve, and the source-artifact check. Called from ml.train.main.

All models here use the RF configuration selected by grouped CV in ml.train (fixed
random_state). Thresholds in every experiment are re-selected on the validation set of
that experiment with the DECISIONS rule, so experiments are comparable with each other.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from eval.metrics import ranking_metrics, select_t_med
from features.build import build_feature_frame, feature_matrix
from ml.split import SRC_GT_BENIGN, SRC_LAB_BENIGN

LC_FRACTIONS = (0.25, 0.5, 0.75, 1.0)
LC_REPEATS = 3


def _feats_from_subs(subs: pd.Series) -> np.ndarray:
    return feature_matrix(build_feature_frame(pd.DataFrame({"sub": subs.to_numpy()}))).to_numpy(dtype=float)


def _summ(rep: dict) -> dict:
    """Compact view of a val_report."""
    p = rep["per_benign_source"]
    g = lambda k, f: p.get(k, {}).get(f, float("nan"))
    return {
        "pr_auc": rep["overall"]["pr_auc"], "roc_auc": rep["overall"]["roc_auc"],
        "t_med": rep["t_med"], "recall_t_med": rep["at_t_med"]["recall"], "fpr_t_med": rep["at_t_med"]["fpr"],
        "precision_t_med": rep["at_t_med"]["precision"],
        "t_high": rep["t_high"], "recall_t_high": rep["at_t_high"]["recall"], "fpr_t_high": rep["at_t_high"]["fpr"],
        "fpr_t_med_gt_benign": g(SRC_GT_BENIGN, "fpr_at_t_med"), "fpr_t_med_lab_benign": g(SRC_LAB_BENIGN, "fpr_at_t_med"),
        "fpr_t_med_non_www": g("non_www_benign_all_sources", "fpr_at_t_med"),
        "pr_auc_vs_gt_benign": g(SRC_GT_BENIGN, "pr_auc"), "pr_auc_vs_lab_benign": g(SRC_LAB_BENIGN, "pr_auc"),
        "roc_auc_vs_gt_benign": g(SRC_GT_BENIGN, "roc_auc"), "roc_auc_vs_lab_benign": g(SRC_LAB_BENIGN, "roc_auc"),
        "n_val_neg": rep["at_t_med"]["fp"] + rep["at_t_med"]["tn"],
    }


def _fit_eval(params, seed, Xtr, ytr, Xva, mva):
    from ml.train import make_rf, val_report
    m = make_rf(params, seed).fit(Xtr, ytr)
    s = m.predict_proba(Xva)[:, 1]
    return m, s, val_report(mva, s)


# ----------------------------------------------------------------- www
def www_experiment(meta, X, params, rf, s_rf, rf_val, seed, log):
    from ml.train import val_report
    tr = (meta["split"] == "train").to_numpy()
    va = (meta["split"] == "val").to_numpy()
    mtr, mva = meta[tr].reset_index(drop=True), meta[va].reset_index(drop=True)
    Xtr, Xva = X[tr], X[va]
    ytr = mtr["label"].to_numpy()
    out = {"counts": {
        "train_neg_bare_www": int(((mtr.label == 0) & mtr.is_bare_www).sum()),
        "train_neg": int((mtr.label == 0).sum()),
        "val_neg_bare_www": int(((mva.label == 0) & mva.is_bare_www).sum()),
        "val_neg": int((mva.label == 0).sum()),
        "bare_www_share_by_source_train": mtr[mtr.label == 0].groupby("source")["is_bare_www"].mean().to_dict(),
        "pos_subs_ending_dot_www": float(mtr.loc[mtr.label == 1, "sub"].str.endswith(".www").mean()),
        "neg_subs_ending_dot_www": int(mtr.loc[mtr.label == 0, "sub"].str.endswith(".www").sum()),
    }}
    log(" www experiment")
    # E0: baseline as trained
    out["E0_keep_all"] = _summ(rf_val)
    # E0b: same model, validation without bare-www negatives, thresholds re-selected there
    keep_va = ~((mva.label == 0) & mva.is_bare_www).to_numpy()
    out["E0b_same_model_val_without_bare_www"] = _summ(val_report(mva[keep_va].reset_index(drop=True), s_rf[keep_va]))
    # E1: retrain without bare-www negatives; evaluate on val without bare-www negatives
    keep_tr = ~((mtr.label == 0) & mtr.is_bare_www).to_numpy()
    m1, s1, r1 = _fit_eval(params, seed, Xtr[keep_tr], ytr[keep_tr], Xva[keep_va], mva[keep_va].reset_index(drop=True))
    out["E1_drop_bare_www_train_and_val"] = _summ(r1)
    s1_www = m1.predict_proba(Xva[~keep_va])[:, 1]
    out["E1_score_of_bare_www_val_rows"] = {"n": int((~keep_va).sum()),
                                            "fpr_at_E1_t_med": float((s1_www >= r1["t_med"]).mean()),
                                            "max_score": float(s1_www.max()) if len(s1_www) else None}
    # E2: strip the trailing '.www' label from positive subs (train and val), keep all negatives
    def strip(mm, XX):
        XX = XX.copy()
        pm = (mm.label == 1).to_numpy() & mm["sub"].str.endswith(".www").to_numpy()
        XX[pm] = _feats_from_subs(mm.loc[pm, "sub"].str[:-4])
        return XX
    _, _, r2 = _fit_eval(params, seed, strip(mtr, Xtr), ytr, strip(mva, Xva), mva)
    out["E2_strip_dot_www_from_positives"] = _summ(r2)
    # Probes on the baseline model (counterfactual: does adding/removing '.www' move the score?)
    t = rf_val["t_med"]
    negm = (mva.label == 0).to_numpy() & ~mva.is_bare_www.to_numpy() & ~mva["sub"].str.endswith(".www").to_numpy()
    sn0 = s_rf[negm]
    sn1 = rf.predict_proba(_feats_from_subs(mva.loc[negm, "sub"] + ".www"))[:, 1]
    posm = (mva.label == 1).to_numpy() & mva["sub"].str.endswith(".www").to_numpy()
    sp0 = s_rf[posm]
    sp1 = rf.predict_proba(_feats_from_subs(mva.loc[posm, "sub"].str[:-4]))[:, 1]
    out["probe_baseline_model"] = {
        "benign_non_www_append_dot_www": {"n": int(negm.sum()), "mean_score_before": float(sn0.mean()),
                                          "mean_score_after": float(sn1.mean()),
                                          "flagged_at_t_med_before": float((sn0 >= t).mean()),
                                          "flagged_at_t_med_after": float((sn1 >= t).mean())},
        "positive_strip_dot_www": {"n": int(posm.sum()), "mean_score_before": float(sp0.mean()),
                                   "mean_score_after": float(sp1.mean()),
                                   "recall_at_t_med_before": float((sp0 >= t).mean()),
                                   "recall_at_t_med_after": float((sp1 >= t).mean())},
    }
    return out


# ----------------------------------------------------------------- learning curve
def learning_curve(meta, X, params, seed, log, mode: str):
    """mode 'all_benign': sample fraction of ALL benign train groups (both sources).
       mode 'lab_only': GraphTunnel benign fixed at 100%, sample fraction of lab benign train groups."""
    tr = (meta["split"] == "train").to_numpy()
    va = (meta["split"] == "val").to_numpy()
    mtr, mva = meta[tr].reset_index(drop=True), meta[va].reset_index(drop=True)
    Xtr, Xva = X[tr], X[va]
    ytr = mtr["label"].to_numpy()
    pos = ytr == 1
    if mode == "all_benign":
        samp = (~pos)
    elif mode == "lab_only":
        samp = (~pos) & (mtr["source"] == SRC_LAB_BENIGN).to_numpy()
    else:
        raise ValueError(mode)
    fixed = pos | ((~pos) & ~samp)
    groups = np.array(sorted(mtr.loc[samp, "group"].unique()))
    rows = []
    log(f" learning curve ({mode}): {len(groups)} sampled groups")
    for frac in LC_FRACTIONS:
        reps = [0] if frac == 1.0 else list(range(1, LC_REPEATS + 1))
        for rep in reps:
            if frac == 1.0:
                chosen = set(groups)
            else:
                rng = np.random.default_rng(seed + 1000 * rep + int(frac * 100))
                chosen = set(rng.choice(groups, size=int(round(frac * len(groups))), replace=False))
            use = fixed | (samp & mtr["group"].isin(chosen).to_numpy())
            _, _, r = _fit_eval(params, seed, Xtr[use], ytr[use], Xva, mva)
            row = {"mode": mode, "fraction": frac, "repeat": rep,
                   "train_neg_rows": int((use & ~pos).sum()),
                   "train_neg_rows_gt": int((use & ~pos & (mtr.source == SRC_GT_BENIGN).to_numpy()).sum()),
                   "train_neg_rows_lab": int((use & ~pos & (mtr.source == SRC_LAB_BENIGN).to_numpy()).sum()),
                   **_summ(r)}
            rows.append(row)
            log(f"  frac={frac} rep={rep} pr_auc={row['pr_auc']:.5f} recall@t_med={row['recall_t_med']:.4f} "
                f"fpr@t_med={row['fpr_t_med']:.4f} lab_fpr={row['fpr_t_med_lab_benign']:.4f}")
    df = pd.DataFrame(rows)
    agg_cols = ["pr_auc", "recall_t_med", "fpr_t_med", "fpr_t_med_gt_benign", "fpr_t_med_lab_benign",
                "fpr_t_med_non_www", "pr_auc_vs_gt_benign", "pr_auc_vs_lab_benign", "t_med", "train_neg_rows"]
    agg = df.groupby("fraction")[agg_cols].agg(["mean", "std"])
    agg.columns = [f"{a}_{b}" for a, b in agg.columns]
    return {"runs": rows, "by_fraction": agg.reset_index().to_dict(orient="records")}


# ----------------------------------------------------------------- source check
def source_check(meta, X, params, seed, log):
    from sklearn.ensemble import RandomForestClassifier
    from ml.train import val_report
    from features.lexical import FEATURE_NAMES
    tr = (meta["split"] == "train").to_numpy()
    va = (meta["split"] == "val").to_numpy()
    out = {}
    log(" source check")
    for name, extra in (("all_benign", None), ("benign_without_bare_www", "nowww")):
        mtr = (meta["label"] == 0).to_numpy() & tr
        mva = (meta["label"] == 0).to_numpy() & va
        if extra:
            mtr &= ~meta["is_bare_www"].to_numpy()
            mva &= ~meta["is_bare_www"].to_numpy()
        ytr_s = (meta.loc[mtr, "source"] == SRC_LAB_BENIGN).to_numpy().astype(int)
        yva_s = (meta.loc[mva, "source"] == SRC_LAB_BENIGN).to_numpy().astype(int)
        clf = RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=seed, n_jobs=-1)
        clf.fit(X[mtr], ytr_s)
        s = clf.predict_proba(X[mva])[:, 1]
        imp = sorted(zip(FEATURE_NAMES, map(float, clf.feature_importances_)), key=lambda kv: -kv[1])[:5]
        out[f"source_classifier_{name}"] = {**ranking_metrics(yva_s, s), "positive_class": "lab_benign",
                                            "train_rows": int(mtr.sum()), "top5_importances": dict(imp)}
    # cross-source transfer: train with ONE benign source, look at the other one
    trm = meta[tr].reset_index(drop=True)
    vam = meta[va].reset_index(drop=True)
    Xtr, Xva = X[tr], X[va]
    for only in (SRC_GT_BENIGN, SRC_LAB_BENIGN):
        other = SRC_LAB_BENIGN if only == SRC_GT_BENIGN else SRC_GT_BENIGN
        use = ((trm.label == 1) | (trm.source == only)).to_numpy()
        from ml.train import make_rf
        m = make_rf(params, seed).fit(Xtr[use], trm.label.to_numpy()[use])
        s = m.predict_proba(Xva)[:, 1]
        own = ((vam.label == 1) | (vam.source == only)).to_numpy()
        t_med = select_t_med(vam.label.to_numpy()[own], s[own])
        rep = val_report(vam, s, t_med=t_med)
        out[f"train_benign_only_{only}"] = {
            "t_med_selected_on_own_source_val": t_med,
            "recall_t_med": rep["at_t_med"]["recall"],
            "fpr_t_med_own_source": rep["per_benign_source"][only]["fpr_at_t_med"],
            "fpr_t_med_other_source": rep["per_benign_source"][other]["fpr_at_t_med"],
            "roc_auc_pos_vs_own": rep["per_benign_source"][only]["roc_auc"],
            "roc_auc_pos_vs_other": rep["per_benign_source"][other]["roc_auc"],
            "pr_auc_pos_vs_other": rep["per_benign_source"][other]["pr_auc"],
        }
    return out


def www_probe(meta, X, rf, s_rf, rf_val, log):
    """For data already transformed by the www rule: does adding '.www' back move the score?"""
    va = (meta["split"] == "val").to_numpy()
    mva = meta[va].reset_index(drop=True)
    t = rf_val["t_med"]
    log(" www probe (drop_and_strip data)")
    negm = (mva.label == 0).to_numpy()
    sn1 = rf.predict_proba(_feats_from_subs(mva.loc[negm, "sub"] + ".www"))[:, 1]
    posm = (mva.label == 1).to_numpy()
    sp1 = rf.predict_proba(_feats_from_subs(mva.loc[posm, "sub"] + ".www"))[:, 1]
    return {
        "val_neg_bare_www_rows": int(((mva.label == 0) & (mva["sub"] == "www")).sum()),
        "val_pos_subs_ending_dot_www": int(((mva.label == 1) & mva["sub"].str.endswith(".www")).sum()),
        "benign_append_dot_www": {"n": int(negm.sum()), "flagged_at_t_med_before": float((s_rf[negm] >= t).mean()),
                                  "flagged_at_t_med_after": float((sn1 >= t).mean()),
                                  "mean_score_before": float(s_rf[negm].mean()), "mean_score_after": float(sn1.mean())},
        "positive_restore_dot_www": {"n": int(posm.sum()), "recall_at_t_med_before": float((s_rf[posm] >= t).mean()),
                                     "recall_at_t_med_after": float((sp1 >= t).mean())},
    }


def run_all(meta, X, params, rf, s_rf, rf_val, seed, log=print, www_rule: str = "keep") -> dict:
    www = ({"www_probe": www_probe(meta, X, rf, s_rf, rf_val, log)} if www_rule == "drop_and_strip"
           else {"www": www_experiment(meta, X, params, rf, s_rf, rf_val, seed, log)})
    return {
        **www,
        "learning_curve_all_benign": learning_curve(meta, X, params, seed, log, "all_benign"),
        "learning_curve_lab_only": learning_curve(meta, X, params, seed, log, "lab_only"),
        "source_check": source_check(meta, X, params, seed, log),
    }


# ----------------------------------------------------------------- CV-fold analyses (train only)
# Validation positives (one family, dnspot) turned out to be separable by sub_len alone, so
# validation recall is saturated. These analyses use the leave-one-family-out folds on TRAIN
# (held-out DNS-shell, dnscat2, iodine, tuns) as harder positives. The operating threshold per
# fold is chosen on that fold's own held-out rows (FPR <= 1%): an oracle operating point used
# only to compare variants with each other, not a deployable threshold.
def _variant_rows(m: pd.DataFrame, X: np.ndarray, variant: str):
    """Return (keep_mask, X_variant) for a www variant."""
    keep = np.ones(len(m), bool)
    Xv = X
    if variant in ("drop_bare_www_neg", "drop_and_strip"):
        keep = ~((m["label"] == 0) & m["is_bare_www"]).to_numpy()
    if variant in ("strip_dot_www_pos", "drop_and_strip"):
        Xv = X.copy()
        pm = (m["label"] == 1).to_numpy() & m["sub"].str.endswith(".www").to_numpy()
        Xv[pm] = _feats_from_subs(m.loc[pm, "sub"].str[:-4])
    return keep, Xv


def _fold_metrics(mte: pd.DataFrame, s: np.ndarray) -> dict:
    y = mte["label"].to_numpy()
    t = select_t_med(y, s)
    neg = y == 0
    src = mte["source"].to_numpy()
    www = mte["is_bare_www"].to_numpy()
    f = lambda mask: float((s[mask] >= t).mean()) if mask.sum() else float("nan")
    return {**ranking_metrics(y, s), "t_fpr1": t, "recall_at_fpr1": float((s[y == 1] >= t).mean()),
            "fpr_gt_benign": f(neg & (src == SRC_GT_BENIGN)), "fpr_lab_benign": f(neg & (src == SRC_LAB_BENIGN)),
            "fpr_non_www": f(neg & ~www)}


def cv_variants(meta, X, params, seed, log, variants=("keep", "drop_bare_www_neg", "strip_dot_www_pos",
                                                       "drop_and_strip")):
    from ml.train import cv_folds, make_rf
    tr = (meta["split"] == "train").to_numpy()
    mtr = meta[tr].reset_index(drop=True)
    Xtr = X[tr]
    folds = cv_folds(mtr, seed)
    out = {}
    for v in variants:
        keep, Xv = _variant_rows(mtr, Xtr, v)
        rows = []
        for a, b, fam in folds:
            a2, b2 = a[keep[a]], b[keep[b]]
            m = make_rf(params, seed).fit(Xv[a2], mtr["label"].to_numpy()[a2])
            s = m.predict_proba(Xv[b2])[:, 1]
            r = {"held_out_family": fam, **_fold_metrics(mtr.iloc[b2].reset_index(drop=True), s)}
            # shortcut probe on this fold: append '.www' to held-out benign non-www subs
            mb = mtr.iloc[b2].reset_index(drop=True)
            nm = (mb.label == 0).to_numpy() & ~mb.is_bare_www.to_numpy() & ~mb["sub"].str.endswith(".www").to_numpy()
            s_app = m.predict_proba(_feats_from_subs(mb.loc[nm, "sub"] + ".www"))[:, 1]
            r["probe_benign_append_www_flagged"] = float((s_app >= r["t_fpr1"]).mean())
            r["probe_benign_before_flagged"] = float((s[nm] >= r["t_fpr1"]).mean())
            rows.append(r)
        df = pd.DataFrame(rows)
        out[v] = {"folds": rows, "mean": df.drop(columns=["held_out_family"]).mean(numeric_only=True).to_dict()}
        log(f"  cv variant {v}: " + ", ".join(f"{k}={out[v]['mean'][k]:.4f}" for k in
                                             ("pr_auc", "recall_at_fpr1", "fpr_lab_benign", "fpr_gt_benign",
                                              "probe_benign_append_www_flagged")))
    return out


def learning_curve_cv(meta, X, params, seed, log, mode: str, variant: str = "keep"):
    from ml.train import cv_folds, make_rf
    tr = (meta["split"] == "train").to_numpy()
    mtr = meta[tr].reset_index(drop=True)
    keep, Xv = _variant_rows(mtr, X[tr], variant)
    folds = cv_folds(mtr, seed)
    y = mtr["label"].to_numpy()
    neg = y == 0
    samp = neg & ((mtr["source"] == SRC_LAB_BENIGN).to_numpy() if mode == "lab_only" else True)
    groups_all = mtr["group"].to_numpy()
    rows = []
    for frac in LC_FRACTIONS:
        reps = [0] if frac == 1.0 else list(range(1, LC_REPEATS + 1))
        for rep in reps:
            ug = np.array(sorted(set(groups_all[samp])))
            if frac == 1.0:
                chosen = set(ug)
            else:
                rng = np.random.default_rng(seed + 1000 * rep + int(frac * 100))
                chosen = set(rng.choice(ug, size=int(round(frac * len(ug))), replace=False))
            in_sample = ~samp | np.isin(groups_all, list(chosen))
            fm = []
            for a, b, fam in folds:
                a2 = a[keep[a] & in_sample[a]]
                b2 = b[keep[b]]
                m = make_rf(params, seed).fit(Xv[a2], y[a2])
                s = m.predict_proba(Xv[b2])[:, 1]
                fm.append(_fold_metrics(mtr.iloc[b2].reset_index(drop=True), s))
            d = pd.DataFrame(fm).mean(numeric_only=True).to_dict()
            row = {"mode": mode, "variant": variant, "fraction": frac, "repeat": rep,
                   "train_neg_rows_full_train": int((in_sample & neg & keep).sum()), **d}
            rows.append(row)
            log(f"  lc-cv {mode}/{variant} frac={frac} rep={rep} pr_auc={d['pr_auc']:.4f} "
                f"recall@fpr1={d['recall_at_fpr1']:.4f} lab_fpr={d['fpr_lab_benign']:.4f} gt_fpr={d['fpr_gt_benign']:.4f}")
    df = pd.DataFrame(rows)
    cols = ["pr_auc", "recall_at_fpr1", "fpr_lab_benign", "fpr_gt_benign", "fpr_non_www", "train_neg_rows_full_train"]
    agg = df.groupby("fraction")[cols].agg(["mean", "std"])
    agg.columns = [f"{a}_{b}" for a, b in agg.columns]
    return {"runs": rows, "by_fraction": agg.reset_index().to_dict(orient="records")}


def main(argv=None) -> int:
    """Extra CV-fold analyses: python -m ml.analysis [--results results/dm4/dm4_results_keep.json]"""
    import argparse, json, time
    from pathlib import Path
    from ml.train import load_pool, _json_default, SEED
    ap = argparse.ArgumentParser()
    from ml.train import run_tag
    from ml.split import DEFAULT_MIN_POS_SUB_LEN
    ap.add_argument("--www-rule", choices=("drop_and_strip", "keep"), default="drop_and_strip")
    ap.add_argument("--min-pos-sub-len", type=int, default=DEFAULT_MIN_POS_SUB_LEN)
    ap.add_argument("--results", type=Path, default=None)
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args(argv)
    tag = run_tag(args.www_rule, args.min_pos_sub_len)
    args.results = args.results or Path(f"results/dm4/dm4_results_{tag}.json")
    args.out = args.out or Path("results/dm4/" + ("dm4_cv_analysis.json" if tag == "keep"
                                                  else f"dm4_cv_analysis_{tag}.json"))
    t0 = time.perf_counter()
    res = json.loads(args.results.read_text(encoding="utf-8"))
    params = res["rf_best"]["params"]
    meta, Xdf = load_pool(www_rule=args.www_rule, min_pos_sub_len=args.min_pos_sub_len)
    X = Xdf.to_numpy(dtype=float)
    log = lambda m: print(m, flush=True)
    note = "train split only; leave-one-family-out folds; per-fold oracle FPR<=1% threshold"
    if args.www_rule == "drop_and_strip":
        # data already transformed: the variant 'as_loaded' applies nothing more
        out = {"params": params, "www_rule": args.www_rule, "min_pos_sub_len": args.min_pos_sub_len, "note": note,
               "cv_variants": cv_variants(meta, X, params, SEED, log, variants=("as_loaded",)),
               "lc_cv_all_benign": learning_curve_cv(meta, X, params, SEED, log, "all_benign", "as_loaded"),
               "lc_cv_lab_only": learning_curve_cv(meta, X, params, SEED, log, "lab_only", "as_loaded")}
        out["seconds"] = round(time.perf_counter() - t0, 1)
        args.out.write_text(json.dumps(out, indent=1, default=_json_default), encoding="utf-8")
        log(f"wrote {args.out} in {out['seconds']}s")
        return 0
    out = {"params": params, "note": note,
           "cv_variants": cv_variants(meta, X, params, SEED, log),
           "lc_cv_all_benign_keep": learning_curve_cv(meta, X, params, SEED, log, "all_benign", "keep"),
           "lc_cv_lab_only_keep": learning_curve_cv(meta, X, params, SEED, log, "lab_only", "keep"),
           "lc_cv_all_benign_drop_and_strip": learning_curve_cv(meta, X, params, SEED, log, "all_benign", "drop_and_strip")}
    out["seconds"] = round(time.perf_counter() - t0, 1)
    args.out.write_text(json.dumps(out, indent=1, default=_json_default), encoding="utf-8")
    log(f"wrote {args.out} in {out['seconds']}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
