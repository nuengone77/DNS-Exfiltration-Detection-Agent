"""DM-4d: retrain with generator meta labels stripped from synthetic training names, synthetic rows
weighted lower, and RF vs B-LR vs B-GBM on the same LOGO metric (DECISIONS 2026-12-21, after DM-4c).

Data: data/processed/split_assignments_syn2.parquet (ml.synthetic --strip-meta), loaded with ml.train.load_pool
(train/val only). Features are computed from the stripped qname; qname_orig keeps the generator name with meta.

Weights (variant "weighted"): benign and GraphTunnel positives weight 1; every synthetic row gets
w = 0.5 * (#GraphTunnel positives) / (#synthetic rows), recomputed on the TRAINING side of every fit (each CV fold
and the final fit), so total synthetic weight = 0.5 x total GraphTunnel-positive weight. Variant "unweighted": all 1.
RF / LGBM get sample_weight; the LR pipeline gets lr__sample_weight (StandardScaler is fit unweighted).

Metric: LOGO over all positive groups on train (4 GraphTunnel families + the synthetic profiles left after the
strip), threshold per fold at FPR <= 1% on that fold's benign; mean recall (ties -> PR-AUC, then grid order);
worst group and per-group reported. Also a DM-4-comparable 4-fold GraphTunnel-only LOGO (synthetic rows always on
the training side).

Stages (results cached in results/dm4d/):
  --stage grids : all grids (lr, gbm, rf) x (weighted, unweighted)
  --stage final : choose the best per family and overall, thresholds, probes, save, spent set LAST
CLI: .venv/Scripts/python -m ml.train_syn2 --stage grids && .venv/Scripts/python -m ml.train_syn2 --stage final
"""

from __future__ import annotations

import argparse
import json
import random
import time
import warnings
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from eval.metrics import (at_threshold, counts_by_threshold, precision_at_prevalence, prior_from_odds,
                          ranking_metrics, select_t_high_prevalence, select_t_med)
from features.lexical import FEATURE_NAMES, FEATURE_SPEC_VERSION
from ml.baselines import GBM_GRID, LR_GRID, make_gbm, make_lr
from ml.synthetic import HOLDOUT_PROFILES, STRIP_RULE, SYN_SOURCE, file_sha256, strip_meta
from ml.train import (RF_GRID, SRC_GT_BENIGN, SRC_LAB_BENIGN, _json_default, cv_folds, fold_recall_at_fpr,
                      grid_iter, library_versions, load_pool, make_rf, save_model, val_report)
from ml.train_syn import feats, fold_metrics, spent_set, worst

# sklearn 1.10 deprecates LogisticRegression(C=...) in favour of alpha; same results, log noise only
warnings.filterwarnings("ignore", message="'C' was deprecated", category=FutureWarning)

ASSIGN = Path("data/processed/split_assignments_syn2.parquet")
RESULTS = Path("results/dm4d")
DC_MODEL = Path("models/rf_fs1.0_20261221_dc")
SRC_GT_POS = "graphtunnel_tunnel"
VARIANTS = {"weighted": 0.5, "unweighted": None}
PRIOR = prior_from_odds(100)
FAMILIES = {
    "lr": {"grid": LR_GRID, "make": make_lr, "prefix": "lr"},
    "gbm": {"grid": GBM_GRID, "make": make_gbm, "prefix": "gbm"},
    "rf": {"grid": RF_GRID, "make": lambda p, seed: make_rf(p, seed), "prefix": "rf"},
}


# ----------------------------------------------------------------- weights / fit
def synthetic_weights(src: np.ndarray, ratio: float | None) -> np.ndarray:
    """Per-row weights: 1 everywhere; synthetic rows share `ratio` x the GraphTunnel-positive total."""
    w = np.ones(len(src), dtype=float)
    if ratio is None:
        return w
    syn = src == SYN_SOURCE
    gt = src == SRC_GT_POS
    if syn.any():
        if not gt.any():
            raise ValueError("weighting needs GraphTunnel positives on the training side")
        w[syn] = ratio * gt.sum() / syn.sum()
    return w


def fit_weighted(model, X, y, w):
    from sklearn.pipeline import Pipeline
    if isinstance(model, Pipeline):
        return model.fit(X, y, **{f"{model.steps[-1][0]}__sample_weight": w})
    return model.fit(X, y, sample_weight=w)


def logo(make, X, y, src, folds, ratio) -> dict:
    per = []
    for a, b, g in folds:
        m = fit_weighted(make(), X[a], y[a], synthetic_weights(src[a], ratio))
        s = m.predict_proba(X[b])[:, 1]
        per.append({"held_out_family": g, **fold_metrics(y[b], s, src[b])})
    return summarize(per)


def summarize(per: list[dict]) -> dict:
    rc = [p["recall_at_fpr1"] for p in per]
    gt = [p["recall_at_fpr1"] for p in per if not p["held_out_family"].startswith("syn:")]
    sy = [p["recall_at_fpr1"] for p in per if p["held_out_family"].startswith("syn:")]
    return {"mean_recall_at_fpr1": float(np.mean(rc)), "worst": worst(per),
            "mean_recall_graphtunnel_groups": float(np.mean(gt)) if gt else float("nan"),
            "mean_recall_synthetic_groups": float(np.mean(sy)) if sy else float("nan"),
            "mean_pr_auc": float(np.mean([p["pr_auc"] for p in per])),
            "mean_fpr_gt_benign": float(np.nanmean([p["fpr_gt_benign"] for p in per])),
            "mean_fpr_lab_benign": float(np.nanmean([p["fpr_lab_benign"] for p in per])),
            "per_group": {p["held_out_family"]: p["recall_at_fpr1"] for p in per}, "folds": per}


def pick(res: list[dict]) -> dict:
    return sorted(enumerate(res), key=lambda ir: (-round(ir[1]["mean_recall_at_fpr1"], 6),
                                                   -round(ir[1]["mean_pr_auc"], 6), ir[0]))[0][1]


def gt4_folds(mtr: pd.DataFrame, seed: int):
    """DM-4-comparable: 4 folds over the GraphTunnel families (+ 4 benign folds); synthetic rows always train."""
    nonsyn = np.nonzero((mtr["source"] != SYN_SOURCE).to_numpy())[0]
    syn = np.nonzero((mtr["source"] == SYN_SOURCE).to_numpy())[0]
    sub = mtr.iloc[nonsyn].reset_index(drop=True)
    out = []
    for a, b, g in cv_folds(sub, seed):
        out.append((np.concatenate([nonsyn[a], syn]), nonsyn[b], g))
    return out


# ----------------------------------------------------------------- data
def load(seed: int):
    man = json.loads(Path("data/processed/split_manifest_syn2.json").read_text(encoding="utf-8"))
    meta, Xdf = load_pool(ASSIGN, www_rule=man["www_rule"], min_pos_sub_len=man["min_pos_sub_len"])
    assert not meta["profile_id"].isin(HOLDOUT_PROFILES).any()
    syn = (meta["source"] == SYN_SOURCE).to_numpy()
    assert (meta.loc[syn, "sub"].str.len() > 10).all(), "stripped synthetic sub <= 10 chars"
    X = Xdf.to_numpy(dtype=float)
    tr, va = (meta["split"] == "train").to_numpy(), (meta["split"] == "val").to_numpy()
    mtr, mva = meta[tr].reset_index(drop=True), meta[va].reset_index(drop=True)
    return man, mtr, mva, X[tr], X[va], mtr["label"].to_numpy(), mva["label"].to_numpy()


# ----------------------------------------------------------------- stage: grids
def run_grids(seed, log):
    man, mtr, mva, Xtr, Xva, ytr, yva = load(seed)
    folds = cv_folds(mtr, seed)
    src = mtr["source"].to_numpy()
    log(f"train {len(mtr)}: GT pos {(src == SRC_GT_POS).sum()}, syn {(src == SYN_SOURCE).sum()}, neg {(ytr == 0).sum()}; "
        f"{len(folds)} LOGO folds: {[g for _, _, g in folds]}")
    for fam in ("lr", "gbm", "rf"):
        for var, ratio in VARIANTS.items():
            p = RESULTS / f"grid_{fam}_{var}.json"
            if p.exists():
                log(f"skip {p} (exists)")
                continue
            log(f"grid {fam} / {var}:")
            res = []
            for params in grid_iter(FAMILIES[fam]["grid"]):
                t0 = time.perf_counter()
                r = logo(lambda: FAMILIES[fam]["make"](params, seed), Xtr, ytr, src, folds, ratio)
                r = {"params": params, **r, "seconds": round(time.perf_counter() - t0, 1)}
                res.append(r)
                log(f"  {params} mean={r['mean_recall_at_fpr1']:.4f} worst={r['worst']['group']}:"
                    f"{r['worst']['recall_at_fpr1']:.3f} iodine={r['per_group']['iodine']:.3f} "
                    f"tuns={r['per_group']['tuns']:.3f} gt={r['mean_recall_graphtunnel_groups']:.4f} ({r['seconds']}s)")
            p.write_text(json.dumps(res, indent=1, default=_json_default), encoding="utf-8")


# ----------------------------------------------------------------- probes
def probe(make, ratio, seed, Xtr, ytr, mtr, folds, final_model, t_med, mva, log) -> dict:
    """(b) for stripped-name training: fold models (profile held out) score the profile's names as trained
    (stripped), as generated (meta labels present = what deployment sees), and with meta values randomised;
    the final model scores validation benign with a session-like label / '.0.<session>' appended."""
    from common.domain import split_qname
    rng = random.Random(seed)
    src = mtr["source"].to_numpy()
    out = {"synthetic": {}, "benign_append": {}}
    for a, b, g in folds:
        if not g.startswith("syn:"):
            continue
        m = fit_weighted(make(), Xtr[a], ytr[a], synthetic_weights(src[a], ratio))
        s_b = m.predict_proba(Xtr[b])[:, 1]
        t_fold = fold_recall_at_fpr(ytr[b], s_b)[0]
        pm = mtr.iloc[b][ytr[b] == 1]
        s_strip = s_b[ytr[b] == 1]
        s_orig = m.predict_proba(feats(pm["qname_orig"]))[:, 1]
        orig_sub = [split_qname(q).sub for q in pm["qname_orig"]]
        rnd = [strip_meta(sb, pid, "randomize", rng) for sb, pid in zip(orig_sub, pm["profile_id"])]
        s_rnd = m.predict_proba(feats([f"{x}.{rd}" for x, rd in zip(rnd, pm["registered_domain"])]))[:, 1]
        out["synthetic"][g] = {
            "n": int(len(pm)), "t_fold": t_fold,
            **{f"recall_t_fold_{k}": float((v >= t_fold).mean()) for k, v in
               (("stripped", s_strip), ("with_meta", s_orig), ("meta_randomised", s_rnd))},
            **{f"recall_t_med_{k}": float((v >= t_med).mean()) for k, v in
               (("stripped", s_strip), ("with_meta", s_orig), ("meta_randomised", s_rnd))}}
        r = out["synthetic"][g]
        log(f"   {g}: t_fold stripped {r['recall_t_fold_stripped']:.3f} with-meta {r['recall_t_fold_with_meta']:.3f} "
            f"randomised {r['recall_t_fold_meta_randomised']:.3f}")
    neg = mva[mva["label"] == 0]
    s0 = final_model.predict_proba(feats(neg["qname"]))[:, 1]
    alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"
    sess = lambda: "".join(rng.choice(alphabet) for _ in range(8))
    for name, fn in (("append_dot_0", lambda x: f"{x}.0"), ("append_session_label", lambda x: f"{x}.{sess()}"),
                     ("append_dot_0_and_session", lambda x: f"{x}.0.{sess()}")):
        s1 = final_model.predict_proba(feats([f"{fn(sb)}.{rd}" for sb, rd in zip(neg["sub"], neg["registered_domain"])]))[:, 1]
        r = {"n": int(len(neg)), "before": float((s0 >= t_med).mean()), "after": float((s1 >= t_med).mean())}
        for sn in (SRC_GT_BENIGN, SRC_LAB_BENIGN):
            mk = (neg["source"] == sn).to_numpy()
            r[f"after_{sn}"] = float((s1[mk] >= t_med).mean())
        out["benign_append"][name] = r
        log(f"   val benign {name}: {r['before']:.4f} -> {r['after']:.4f}")
    return out


def explain(fam: str, model) -> dict:
    if fam == "lr":
        coef = model.named_steps["lr"].coef_.ravel()
        return {"type": "standardised LR coefficients", **dict(sorted(zip(FEATURE_NAMES, map(float, coef)),
                                                                      key=lambda kv: -abs(kv[1])))}
    imp = model.feature_importances_.astype(float)
    imp = imp / imp.sum() if imp.sum() else imp
    return {"type": "feature_importances (normalised)", **dict(sorted(zip(FEATURE_NAMES, map(float, imp)),
                                                                       key=lambda kv: -kv[1]))}


def oof_scores(make, ratio, Xtr, ytr, src, folds):
    oof = np.full(len(ytr), np.nan)
    for a, b, _ in folds:
        oof[b] = fit_weighted(make(), Xtr[a], ytr[a], synthetic_weights(src[a], ratio)).predict_proba(Xtr[b])[:, 1]
    assert not np.isnan(oof).any()
    return oof


def thresholds_from_oof(ytr, oof, src, fam_arr):
    t_med = select_t_med(ytr, oof, 0.01)
    t_high = select_t_high_prevalence(ytr, oof, PRIOR, 0.95)
    thr, tp, fp, P, N = counts_by_threshold(ytr, oof)
    pr = np.array([precision_at_prevalence(a / P, b / N, PRIOR) if a > 0 else np.nan for a, b in zip(tp, fp)])
    i = int(np.nanargmax(pr))

    def at(t):
        r = at_threshold(ytr, oof, t)
        r["precision_at_1_in_100"] = precision_at_prevalence(r["recall"], r["fpr"], PRIOR)
        r["fpr_gt_benign"] = float((oof[(ytr == 0) & (src == SRC_GT_BENIGN)] >= t).mean())
        r["fpr_lab_benign"] = float((oof[(ytr == 0) & (src == SRC_LAB_BENIGN)] >= t).mean())
        r["recall_per_group"] = {f: float((oof[(ytr == 1) & (fam_arr == f)] >= t).mean()) for f in sorted(set(fam_arr[ytr == 1]))}
        return r
    return {"t_med_oof": t_med, "t_high_oof": t_high, "at_t_med_oof": at(t_med),
            "at_t_high_oof": at(t_high) if np.isfinite(t_high) else None,
            "max_precision_at_1_in_100": {"precision": float(pr[i]), "threshold": float(thr[i]),
                                          "recall": float(tp[i] / P), "fpr": float(fp[i] / N), "fp": int(fp[i])},
            "oof_ranking": ranking_metrics(ytr, oof)}


# ----------------------------------------------------------------- stage: final
def run_final(seed, date, log):
    import joblib
    man, mtr, mva, Xtr, Xva, ytr, yva = load(seed)
    folds = cv_folds(mtr, seed)
    f4 = gt4_folds(mtr, seed)
    src, fam_arr = mtr["source"].to_numpy(), mtr["tool_family"].to_numpy()
    grids = {(f, v): json.loads((RESULTS / f"grid_{f}_{v}.json").read_text(encoding="utf-8"))
             for f in FAMILIES for v in VARIANTS}
    best = {k: pick(r) for k, r in grids.items()}
    per_family = {}
    for f in FAMILIES:
        cands = [(v, best[(f, v)]) for v in VARIANTS]
        v, b = sorted(cands, key=lambda c: (-round(c[1]["mean_recall_at_fpr1"], 6), -round(c[1]["mean_pr_auc"], 6),
                                            list(VARIANTS).index(c[0])))[0]
        per_family[f] = {"variant": v, "params": b["params"]}
    overall = sorted(FAMILIES, key=lambda f: (-round(best[(f, per_family[f]['variant'])]["mean_recall_at_fpr1"], 6),
                                              -round(best[(f, per_family[f]['variant'])]["mean_pr_auc"], 6),
                                              ["rf", "gbm", "lr"].index(f)))[0]
    log(f"best per family: {per_family}; overall: {overall}")
    dc_man = json.loads((DC_MODEL / "manifest.json").read_text(encoding="utf-8"))
    fam_out = {}
    finals = {}
    for f, sel in per_family.items():
        ratio = VARIANTS[sel["variant"]]
        make = lambda f=f, sel=sel: FAMILIES[f]["make"](sel["params"], seed)
        log(f"{f} ({sel['variant']}): OOF thresholds, final fit, GT-4 LOGO, probes")
        oof = oof_scores(make, ratio, Xtr, ytr, src, folds)
        th = thresholds_from_oof(ytr, oof, src, fam_arr)
        model = fit_weighted(make(), Xtr, ytr, synthetic_weights(src, ratio))
        finals[f] = model
        s_va = model.predict_proba(Xva)[:, 1]
        t_med_val = select_t_med(yva, s_va, 0.01)
        t_med = th["t_med_oof"]
        rv = val_report(mva, s_va, t_med=t_med, t_high=th["t_high_oof"] if np.isfinite(th["t_high_oof"]) else 1e9)
        rv2 = val_report(mva, s_va, t_med=t_med_val, t_high=1e9)
        g4 = logo(make, Xtr, ytr, src, f4, ratio)
        log(f"  t_med_oof={t_med:.4g} t_med_val={t_med_val:.4g} t_high={th['t_high_oof']} "
            f"maxprec@1:100={th['max_precision_at_1_in_100']} GT4 mean={g4['mean_recall_at_fpr1']:.4f}")
        fam_out[f] = {
            "variant": sel["variant"], "params": sel["params"],
            "logo": {k: v for k, v in best[(f, sel["variant"])].items() if k != "folds"},
            "logo_other_variant": {k: v for k, v in best[(f, [x for x in VARIANTS if x != sel["variant"]][0])].items()
                                   if k != "folds"},
            "gt4_logo_dm4_comparable": {k: v for k, v in g4.items() if k != "folds"},
            "thresholds": {**th, "t_med_val": t_med_val},
            "val_at_t_med_oof": {"recall": rv["at_t_med"]["recall"], "fpr": rv["at_t_med"]["fpr"],
                                 "fpr_gt": rv["per_benign_source"][SRC_GT_BENIGN]["fpr_at_t_med"],
                                 "fpr_lab": rv["per_benign_source"][SRC_LAB_BENIGN]["fpr_at_t_med"], "pr_auc": rv["overall"]["pr_auc"]},
            "val_at_t_med_val": {"recall": rv2["at_t_med"]["recall"], "fpr": rv2["at_t_med"]["fpr"],
                                 "fpr_gt": rv2["per_benign_source"][SRC_GT_BENIGN]["fpr_at_t_med"],
                                 "fpr_lab": rv2["per_benign_source"][SRC_LAB_BENIGN]["fpr_at_t_med"]},
            "per_source_fpr_at_t_med_oof": {"oof_gt": th["at_t_med_oof"]["fpr_gt_benign"], "oof_lab": th["at_t_med_oof"]["fpr_lab_benign"]},
            "explain": explain(f, model),
            "probe": probe(make, ratio, seed, Xtr, ytr, mtr, folds, model, t_med, mva, log),
        }
    # save the overall best
    f = overall
    sel = fam_out[f]
    prefix = FAMILIES[f]["prefix"]
    model_id = f"{prefix}_fs{FEATURE_SPEC_VERSION}_{date}_syn2"
    t_high = sel["thresholds"]["t_high_oof"]
    manifest = build_manifest(model_id, f, sel, man, seed, dc_man)
    card = build_card(model_id, f, sel, man, seed)
    saved = save_model(finals[f], model_id, manifest, card)
    results = {"created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
               "assignment_sha256": man["assignment_sha256"], "n_logo_groups": len(folds),
               "logo_groups": [g for _, _, g in folds],
               "rows": {"train_gt_pos": int((src == SRC_GT_POS).sum()), "train_syn": int((src == SYN_SOURCE).sum()),
                        "train_neg": int((ytr == 0).sum())},
               "weights": {v: (float(synthetic_weights(src, r)[src == SYN_SOURCE][0]) if r else 1.0) for v, r in VARIANTS.items()},
               "grid_best": {f"{a}|{b}": {k: v for k, v in r.items() if k != "folds"} for (a, b), r in best.items()},
               "families": fam_out, "overall_best": f,
               "saved_model": {"model_id": model_id, "model_sha256": saved["model_sha256"], "model_bytes": saved["model_bytes"]}}
    (RESULTS / "dm4d_results.json").write_text(json.dumps(results, indent=1, default=_json_default), encoding="utf-8")
    log(f"saved models/{model_id}/ and {RESULTS / 'dm4d_results.json'}")
    # LAST: spent set, information only
    sp = spent_set(finals[f], sel["thresholds"]["t_med_oof"], t_high, ASSIGN)
    sp["model_id"] = model_id
    (RESULTS / "dm4d_spent_set_info_only.json").write_text(json.dumps(sp, indent=1, default=_json_default), encoding="utf-8")
    log("spent set (information only): " + json.dumps({k: sp[k] for k in ("test_unknown", "wildcard", "crossEndPoint")}))
    return 0


def build_manifest(model_id, fam, sel, man, seed, dc_man):
    th = sel["thresholds"]
    warnings = ["NOT frozen; no test set used. Held-out synthetic profiles and a new benign set are evaluated later, once."]
    if not np.isfinite(th["t_high_oof"]):
        mp = th["max_precision_at_1_in_100"]
        warnings.append(f"t_high is unreachable under the DECISIONS rule (no OOF threshold reaches precision 0.95 at 1:100); "
                        f"max OOF precision at 1:100 = {mp['precision']:.3f} at t = {mp['threshold']:.4g} (recall {mp['recall']:.4f}). "
                        "No fallback chosen; humans decide.")
    algo = {"rf": "RandomForestClassifier", "gbm": "LGBMClassifier", "lr": "StandardScaler+LogisticRegression"}[fam]
    return {
        "model_id": model_id, "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "algorithm": algo, "feature_spec_version": FEATURE_SPEC_VERSION, "feature_names": list(FEATURE_NAMES),
        "thresholds": {"t_med": th["t_med_oof"], "t_high": th["t_high_oof"]},
        "threshold_rule": "t_med = lowest t with FPR <= 1% on pooled OOF benign of the LOGO CV on train (validation-based value "
                          "reported); t_high = DECISIONS rule (OOF, precision >= 0.95 at 1:100, pi = 1/101); inf = unreachable",
        "thresholds_detail": th,
        "hyperparameters": {**sel["params"], "random_state": seed},
        "selection": {"metric": "LOGO over all positive groups on train, recall at FPR <= 1% (per-fold threshold), mean; "
                                "ties -> PR-AUC", "variant": sel["variant"], "logo": sel["logo"],
                      "gt4_logo_dm4_comparable": sel["gt4_logo_dm4_comparable"]},
        "synthetic_weighting": {"variant": sel["variant"], "rule": "synthetic total weight = 0.5 x GraphTunnel-positive total "
                                "weight, recomputed on the training side of every fit; others weight 1" if sel["variant"] == "weighted"
                                else "unweighted (all rows weight 1)"},
        "strip_rule": STRIP_RULE, "strip_counts": man["strip_meta"],
        "training_data": {"split_file": str(ASSIGN).replace("\\", "/"), "split_file_sha256": file_sha256(ASSIGN),
                          "assignment_sha256": man["assignment_sha256"], "based_on_dc": man["based_on"],
                          "generator": man["generator"], "synthetic_sample": {k: man["synthetic_sample"][k] for k in ("file", "sha256", "seed", "params")},
                          "cap": man["cap"], "counts": man["counts"]},
        "held_out_synthetic": {"profiles": list(HOLDOUT_PROFILES), "seed": man["holdout"]["seed"], "file_sha256": man["holdout"]["sha256"],
                               "status": "not stripped, never used in DM-4d"},
        "validation_dnspot_continuity": {"at_t_med_oof": sel["val_at_t_med_oof"], "at_t_med_val": sel["val_at_t_med_val"]},
        "explain": sel["explain"], "feature_importances_dc_model": dc_man["feature_importances"],
        "warnings": warnings, "test_split_used": False, "frozen": None,
        "library_versions": library_versions(),
        "source_sha256": {p: file_sha256(Path(p)) for p in ("ml/train_syn2.py", "ml/train_syn.py", "ml/synthetic.py", "ml/train.py",
                                                             "ml/split.py", "ml/baselines.py", "eval/metrics.py", "features/lexical.py",
                                                             "features/build.py", "common/domain.py", "sim/exfil_sim.py")},
        "inference_note": "deployed names keep their seq/session/counter labels; see the with-meta probe in the DM-4d report",
    }


def build_card(model_id, fam, sel, man, seed):
    th, lg = sel["thresholds"], sel["logo"]
    return "\n".join([
        f"# Model card: {model_id}", "",
        f"{fam.upper()} on the 16 contract features; GraphTunnel tunnel families + synthetic generator names with the "
        "meta labels stripped (DM-4d). NOT frozen; no test set used.", "",
        "## Files", "- model.joblib sha256 `{{MODEL_SHA256}}` ({{MODEL_BYTES}} bytes). joblib is pickle: verify before loading.", "",
        "## Selection", f"- variant: {sel['variant']}; params `{sel['params']}`, random_state {seed}",
        f"- LOGO mean recall at FPR 1%: {lg['mean_recall_at_fpr1']:.4f}; worst {lg['worst']['group']} {lg['worst']['recall_at_fpr1']:.4f}",
        "- per group: " + ", ".join(f"{g} {r:.3f}" for g, r in lg["per_group"].items()),
        f"- DM-4-comparable 4-fold GraphTunnel LOGO mean: {sel['gt4_logo_dm4_comparable']['mean_recall_at_fpr1']:.4f}", "",
        "## Thresholds (not frozen)", f"- t_med = {th['t_med_oof']:.4g} (pooled OOF benign); validation-based {th['t_med_val']:.4g}",
        f"- t_high = {th['t_high_oof']} (DECISIONS rule); max OOF precision at 1:100 {th['max_precision_at_1_in_100']['precision']:.3f} "
        f"(recall {th['max_precision_at_1_in_100']['recall']:.4f})", "",
        "## Strip rule", f"- {STRIP_RULE}", "",
        "## Data", f"- split assignment sha256 `{man['assignment_sha256']}`; generator {man['generator']['version']} sample sha256 "
        f"`{man['synthetic_sample']['sha256']}`; held out {', '.join(HOLDOUT_PROFILES)} (seed {man['holdout']['seed']}, not used)", "",
    ])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", choices=("grids", "final"), required=True)
    ap.add_argument("--seed", type=int, default=1234)
    ap.add_argument("--date", default=datetime.now().strftime("%Y%m%d"))
    args = ap.parse_args(argv)
    RESULTS.mkdir(parents=True, exist_ok=True)
    log = lambda m: print(m, flush=True)
    t0 = time.perf_counter()
    if args.stage == "grids":
        run_grids(args.seed, log)
    else:
        run_final(args.seed, args.date, log)
    log(f"stage {args.stage} done in {time.perf_counter() - t0:.0f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
