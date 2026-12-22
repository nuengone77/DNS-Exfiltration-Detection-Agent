"""DM-5 X2: feature-group ablation on TRAIN/VALIDATION ONLY (never test).

Same hyperparameters as the frozen model (manifest), same data (split_assignments_dc.parquet, www rule +
positive filter), same leave-one-family-out grouped CV. For each variant the RF is retrained on the
selected feature columns only. Metrics:
  - grouped CV on train: per-fold recall at FPR <= 1% (threshold on that fold's benign), PR-AUC, per-source FPR
  - validation: PR-AUC, recall/FPR at a t_med chosen on validation for THIS variant (FPR <= 1%), per-source FPR
The contract (7.2) has no feature groups; the grouping below is ours (documented in the DM-5 report).

CLI: .venv/Scripts/python -m ml.ablation
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import numpy as np

from eval.metrics import ranking_metrics, select_t_med
from features.lexical import FEATURE_NAMES

GROUPS = {
    "length": ["sub_len", "sub_num_labels", "max_label_len", "mean_label_len"],
    "randomness": ["sub_entropy", "unique_char_ratio"],
    "char_composition": ["digit_ratio", "alpha_ratio", "other_ratio", "hex_ratio", "vowel_ratio",
                         "longest_digit_run", "longest_consonant_run"],
    "charset_flags": ["charset_hex", "charset_base32", "charset_b64url"],
}
assert sorted(sum(GROUPS.values(), [])) == sorted(FEATURE_NAMES)


def variants() -> dict[str, list[str]]:
    v = {"all_16": list(FEATURE_NAMES)}
    for g, cols in GROUPS.items():
        v[f"only_{g}"] = cols
    for g, cols in GROUPS.items():
        v[f"without_{g}"] = [c for c in FEATURE_NAMES if c not in cols]
    return v


def _src_fpr(m, s, t, src):
    mask = (m["label"].to_numpy() == 0) & (m["source"].to_numpy() == src)
    return float((s[mask] >= t).mean()) if mask.any() else float("nan")


def run(meta, X, params, seed, log=print) -> dict:
    from ml.train import cv_folds, fold_recall_at_fpr, make_rf
    y = meta["label"].to_numpy()
    tr = (meta["split"] == "train").to_numpy()
    va = (meta["split"] == "val").to_numpy()
    mtr, mva = meta[tr].reset_index(drop=True), meta[va].reset_index(drop=True)
    Xtr, Xva, ytr, yva = X[tr], X[va], y[tr], y[va]
    folds = cv_folds(mtr, seed)
    out = {}
    for name, cols in variants().items():
        t0 = time.perf_counter()
        idx = [FEATURE_NAMES.index(c) for c in cols]
        per = []
        for a, b, fam in folds:
            s = make_rf(params, seed).fit(Xtr[a][:, idx], ytr[a]).predict_proba(Xtr[b][:, idx])[:, 1]
            t, rec, fpr = fold_recall_at_fpr(ytr[b], s)
            mb = mtr.iloc[b].reset_index(drop=True)
            per.append({"held_out_family": fam, "recall_at_fpr1": rec, "fpr": fpr,
                        "pr_auc": ranking_metrics(ytr[b], s)["pr_auc"],
                        "fpr_gt_benign": _src_fpr(mb, s, t, "graphtunnel_benign"),
                        "fpr_lab_benign": _src_fpr(mb, s, t, "lab_benign")})
        m = make_rf(params, seed).fit(Xtr[:, idx], ytr)
        s_va = m.predict_proba(Xva[:, idx])[:, 1]
        t_va = select_t_med(yva, s_va, 0.01)
        out[name] = {
            "features": cols,
            "cv_recall_at_fpr1_mean": float(np.mean([p["recall_at_fpr1"] for p in per])),
            "cv_pr_auc_mean": float(np.mean([p["pr_auc"] for p in per])),
            "cv_fpr_gt_benign_mean": float(np.mean([p["fpr_gt_benign"] for p in per])),
            "cv_fpr_lab_benign_mean": float(np.mean([p["fpr_lab_benign"] for p in per])),
            "cv_folds": per,
            "val": {**ranking_metrics(yva, s_va), "t_med_this_variant": t_va,
                    "recall_at_t_med": float((s_va[yva == 1] >= t_va).mean()),
                    "fpr_at_t_med": float((s_va[yva == 0] >= t_va).mean()),
                    "fpr_gt_benign": _src_fpr(mva, s_va, t_va, "graphtunnel_benign"),
                    "fpr_lab_benign": _src_fpr(mva, s_va, t_va, "lab_benign")},
            "seconds": round(time.perf_counter() - t0, 1),
        }
        r = out[name]
        log(f"  {name:28s} cv_recall@fpr1={r['cv_recall_at_fpr1_mean']:.4f} "
            f"[{' '.join(f'{p['held_out_family']}={p['recall_at_fpr1']:.3f}' for p in per)}] "
            f"cv_pr_auc={r['cv_pr_auc_mean']:.4f} val_recall={r['val']['recall_at_t_med']:.4f} "
            f"val_fpr_lab={r['val']['fpr_lab_benign']:.4f}")
    return out


def main(argv=None) -> int:
    from ml.train import _json_default, load_pool
    ap = argparse.ArgumentParser()
    ap.add_argument("--model-dir", type=Path, default=Path("models/rf_fs1.0_20261221_dc"))
    ap.add_argument("--out", type=Path, default=Path("results/dm5/dm5_x2_ablation.json"))
    args = ap.parse_args(argv)
    man = json.loads((args.model_dir / "manifest.json").read_text(encoding="utf-8"))
    params = {k: v for k, v in man["hyperparameters"].items() if k != "random_state"}
    seed = man["hyperparameters"]["random_state"]
    meta, Xdf = load_pool(www_rule=man["www_rule"]["name"], min_pos_sub_len=man["positive_filter"]["min_pos_sub_len"])
    t0 = time.perf_counter()
    res = {"note": "train/validation only; test never loaded (ml.train.load_pool refuses other splits)",
           "params": params, "seed": seed, "groups": GROUPS,
           "results": run(meta, Xdf.to_numpy(dtype=float), params, seed, lambda m: print(m, flush=True))}
    res["seconds"] = round(time.perf_counter() - t0, 1)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(res, indent=1, default=_json_default), encoding="utf-8")
    print(f"wrote {args.out} in {res['seconds']}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
