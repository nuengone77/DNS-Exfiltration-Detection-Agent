"""DM-5 step A: set t_high by the revised DECISIONS rule and freeze model + thresholds.

Revised rule (DECISIONS 2026-12-21, docs/plan_latest.md section 21):
  t_med  = lowest threshold with FPR <= 1% on VALIDATION (kept from DM-4, re-checked here)
  t_high = lowest threshold whose precision >= 0.95 at assumed attack prevalence 1:100
           (pi = 1/101; precision = TPR*pi / (TPR*pi + FPR*(1-pi))), computed from the pooled
           out-of-fold leave-one-family-out grouped-CV scores on TRAIN.

Only train/val rows are loaded (ml.train.load_pool). model.joblib is never written; its sha256 is
checked before and after. The manifest gets a "frozen" block that ml/evaluate.py enforces.

CLI: .venv/Scripts/python -m ml.freeze --model-dir models/rf_fs1.0_20261221_dc
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from eval.metrics import (at_threshold, precision_at_prevalence, prior_from_odds, select_t_high_prevalence,
                          select_t_med)
from ml.split import manifest_path

PREVALENCE_ODDS = 100          # 1:100
MIN_PRECISION = 0.95
T_HIGH_RULE = ("t_high = lowest threshold whose precision >= 0.95 at assumed attack prevalence 1:100 "
               "(pi = 1/101; precision = TPR*pi / (TPR*pi + FPR*(1-pi))), computed from pooled out-of-fold "
               "leave-one-family-out grouped-CV scores on train")
T_MED_RULE = "t_med = lowest threshold with FPR <= 1% on validation"
DECISION_REF = ("DECISIONS 2026-12-21 'Threshold selection rule' (revised) and 'Model for DM-5' "
                "(docs/plan_latest.md section 21)")


def sha256_file(path: Path) -> str:
    from ml.train import _sha256
    return _sha256(Path(path))


def compute_thresholds(manifest: dict, model, assign_path: Path) -> dict:
    """Recompute OOF scores on train with the manifest's hyperparameters and pick t_high; re-check t_med."""
    from ml.train import cv_folds, load_pool, make_rf, val_report
    params = {k: v for k, v in manifest["hyperparameters"].items() if k != "random_state"}
    seed = manifest["hyperparameters"]["random_state"]
    meta, Xdf = load_pool(assign_path, www_rule=manifest["www_rule"]["name"],
                          min_pos_sub_len=manifest["positive_filter"]["min_pos_sub_len"])
    X = Xdf.to_numpy(dtype=float)
    y = meta["label"].to_numpy()
    tr = (meta["split"] == "train").to_numpy()
    va = (meta["split"] == "val").to_numpy()
    mtr, mva = meta[tr].reset_index(drop=True), meta[va].reset_index(drop=True)
    Xtr, ytr = X[tr], y[tr]
    folds = cv_folds(mtr, seed)
    oof = np.full(len(ytr), np.nan)
    for a, b, _ in folds:
        oof[b] = make_rf(params, seed).fit(Xtr[a], ytr[a]).predict_proba(Xtr[b])[:, 1]
    assert not np.isnan(oof).any()
    prior = prior_from_odds(PREVALENCE_ODDS)
    t_high = select_t_high_prevalence(ytr, oof, prior, MIN_PRECISION)

    s_va = model.predict_proba(X[va])[:, 1]
    t_med_recheck = select_t_med(y[va], s_va, 0.01)
    t_med = float(manifest["thresholds"]["t_med"])
    rep = val_report(mva, s_va, t_med=t_med, t_high=t_high)

    fam = mtr["tool_family"].to_numpy()
    src = mtr["source"].to_numpy()
    r_oof = at_threshold(ytr, oof, t_high)
    oof_info = {
        **r_oof,
        "precision_at_prior": precision_at_prevalence(r_oof["recall"], r_oof["fpr"], prior),
        "recall_per_family": {f: float((oof[(ytr == 1) & (fam == f)] >= t_high).mean())
                              for f in sorted(set(fam[ytr == 1]))},
        "fpr_gt_benign": float((oof[(ytr == 0) & (src == "graphtunnel_benign")] >= t_high).mean()),
        "fpr_lab_benign": float((oof[(ytr == 0) & (src == "lab_benign")] >= t_high).mean()),
    }
    return {"t_med": t_med, "t_med_recheck_on_val": t_med_recheck, "t_high": t_high, "prior": prior,
            "oof_at_t_high": oof_info, "val_report": rep}


def update_card(card: str, t_med: float, t_high: float, rep: dict, oof_info: dict, frozen_at: str) -> str:
    # drop the old t_high<t_med warning line(s)
    card = "\n".join(l for l in card.splitlines() if not l.startswith("- t_high (")) + "\n"
    new_line = (f"- t_high = {t_high:.4f} ({T_HIGH_RULE}; revised rule, {DECISION_REF}). "
                f"On validation: recall {rep['at_t_high']['recall']:.4f}, FPR {rep['at_t_high']['fpr']:.4f}, "
                f"precision {rep['at_t_high']['precision']:.4f}. On train OOF: recall {oof_info['recall']:.4f}, "
                f"FPR {oof_info['fpr']:.5f}, precision at 1:100 {oof_info['precision_at_prior']:.4f}. "
                f"(The DM-4 validation-precision rule gave 1.41e-05 < t_med and was replaced.)")
    card, n = re.subn(r"^- t_high = .*$", new_line.replace("\\", "\\\\"), card, flags=re.M)
    if n != 1:
        raise RuntimeError("could not find the t_high line in the model card")
    card = card.replace("## Thresholds (validation)", "## Thresholds (FROZEN " + frozen_at + ")")
    if t_high < t_med:
        card = card.replace("## WARNINGS\n", f"## WARNINGS\n- t_high ({t_high:.4g}) < t_med ({t_med:.4g}) "
                                             "even with the revised rule.\n")
    # an empty WARNINGS header would be misleading
    card = re.sub(r"## WARNINGS\n\n", "", card)
    card = card.replace("Validation numbers only; the test split was NOT used.",
                        "Frozen for DM-5 at " + frozen_at + "; see manifest 'frozen' and 'test_split_used'.")
    return card


def main(argv=None) -> int:
    import joblib
    ap = argparse.ArgumentParser()
    ap.add_argument("--model-dir", type=Path, default=Path("models/rf_fs1.0_20261221_dc"))
    ap.add_argument("--assign", type=Path, default=Path("data/processed/split_assignments_dc.parquet"))
    ap.add_argument("--expect-sha256", default="564ad4d734dd8426bc9ed06c47ef776210d98b45c48a9989db2b5beb1320184f")
    args = ap.parse_args(argv)
    mp, cp, jp = args.model_dir / "manifest.json", args.model_dir / "model_card.md", args.model_dir / "model.joblib"
    man = json.loads(mp.read_text(encoding="utf-8"))
    if "frozen" in man:
        raise SystemExit(f"{mp} is already frozen at {man['frozen']['frozen_at']}; refusing to re-freeze")
    if man.get("test_split_used"):
        raise SystemExit("test split already used; refusing to change thresholds")
    sha_before = sha256_file(jp)
    if sha_before != args.expect_sha256 or sha_before != man["model_sha256"]:
        raise SystemExit(f"model.joblib sha256 {sha_before} does not match expected/manifest")
    model = joblib.load(jp)                       # hash verified before loading (pickle)
    res = compute_thresholds(man, model, args.assign)
    if not np.isclose(res["t_med_recheck_on_val"], res["t_med"], rtol=0, atol=1e-12):
        raise SystemExit(f"t_med recheck {res['t_med_recheck_on_val']} != manifest {res['t_med']}")
    frozen_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    split_man = json.loads(manifest_path(args.assign).read_text(encoding="utf-8"))

    shutil.copyfile(mp, args.model_dir / "manifest_prefreeze_dm4.json")
    shutil.copyfile(cp, args.model_dir / "model_card_prefreeze_dm4.md")
    rep = res["val_report"]
    man["thresholds_dm4_validation_rule"] = {"t_med": man["thresholds"]["t_med"], "t_high": man["thresholds"]["t_high"],
                                             "rule": man["threshold_rule"], "status": "replaced 2026-12-21"}
    man["thresholds"] = {"t_med": res["t_med"], "t_high": res["t_high"]}
    man["threshold_rule"] = f"{T_MED_RULE}; {T_HIGH_RULE}; predict positive if p >= t"
    man["threshold_rule_decision"] = DECISION_REF
    man["thresholds_detail"] = {"prior": res["prior"], "prevalence_odds": f"1:{PREVALENCE_ODDS}",
                                "min_precision": MIN_PRECISION, "t_high_on_train_oof": res["oof_at_t_high"],
                                "t_high_on_validation": rep["at_t_high"],
                                "t_high_on_validation_per_source_fpr": {
                                    k: v["fpr_at_t_high"] for k, v in rep["per_benign_source"].items()}}
    man["validation_metrics"]["at_t_high"] = rep["at_t_high"]
    for k, v in rep["per_benign_source"].items():
        if k in man["validation_metrics"]["per_benign_source"]:
            man["validation_metrics"]["per_benign_source"][k]["fpr_at_t_high"] = v["fpr_at_t_high"]
    man["warnings"] = [w for w in man["warnings"] if not w.startswith("t_high (")]
    if res["t_high"] < res["t_med"]:
        man["warnings"].insert(0, f"t_high ({res['t_high']:.4g}) < t_med ({res['t_med']:.4g}) even with the revised rule.")
    man["frozen"] = {
        "frozen_at": frozen_at,
        "model_sha256": sha_before, "model_bytes": jp.stat().st_size,
        "thresholds": dict(man["thresholds"]),
        "split_file": str(args.assign).replace("\\", "/"), "split_file_sha256": sha256_file(args.assign),
        "assignment_sha256": split_man["assignment_sha256"],
        "www_rule": man["www_rule"]["name"],
        "min_pos_sub_len": man["positive_filter"]["min_pos_sub_len"],
        "feature_spec_version": man["feature_spec_version"],
        "feature_names": man["feature_names"],
        "decision": DECISION_REF,
        "note": "ml/evaluate.py refuses to run if the model hash, thresholds or split file differ from this block",
    }
    man["test_split_used"] = False
    from ml.train import _json_default
    mp.write_text(json.dumps(man, indent=1, default=_json_default), encoding="utf-8")
    cp.write_text(update_card(cp.read_text(encoding="utf-8"), res["t_med"], res["t_high"], rep,
                              res["oof_at_t_high"], frozen_at), encoding="utf-8")
    sha_after = sha256_file(jp)
    if sha_after != sha_before:
        raise SystemExit("model.joblib changed during freeze")
    out = {"frozen_at": frozen_at, "sha256_before": sha_before, "sha256_after": sha_after,
           "t_med": res["t_med"], "t_med_recheck_on_val": res["t_med_recheck_on_val"], "t_high": res["t_high"],
           "prior": res["prior"], "oof_at_t_high": res["oof_at_t_high"], "val_at_t_high": rep["at_t_high"],
           "val_at_t_med": rep["at_t_med"],
           "val_per_source": {k: {"fpr_at_t_med": v["fpr_at_t_med"], "fpr_at_t_high": v["fpr_at_t_high"]}
                              for k, v in rep["per_benign_source"].items()}}
    Path("results/dm5").mkdir(parents=True, exist_ok=True)
    Path("results/dm5/dm5_freeze.json").write_text(json.dumps(out, indent=1, default=_json_default), encoding="utf-8")
    print(json.dumps(out, indent=1, default=_json_default))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
