"""DM-5 step B: evaluate the FROZEN model ONCE on the test sets.

Guards (refuse to run):
  - the manifest has no "frozen" block (ml/freeze.py not run)
  - sha256(model.joblib) differs from frozen.model_sha256 / manifest.model_sha256 (checked BEFORE loading the pickle)
  - manifest thresholds differ from frozen.thresholds
  - sha256 of the split file differs from frozen.split_file_sha256
  - the test sets were already used (manifest test_split_used true, or the lock file exists)
The run is recorded as used BEFORE test rows are loaded (so a crash cannot be retried silently) and
completed with a timestamp afterwards.

Sets (all from split_assignments_dc.parquet, www rule + positive filter already applied):
  test benign (GraphTunnel + lab), test_unknown (4 unseen tools), robustness (crossEndPoint = AndIodine
  positives; wildcard = benign; the robustness_excluded_overlap rows stay excluded).

--dry-run-on-val runs the same code on VALIDATION rows (allowed) without touching test or the manifest,
to check the code path before the single real run.

CLI: .venv/Scripts/python -m ml.evaluate --dry-run-on-val
     .venv/Scripts/python -m ml.evaluate            # the one real run
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from eval.metrics import (at_threshold, precision_at_prevalence, prior_from_odds, ranking_metrics,
                          wilson_interval)
from features.build import build_feature_frame, feature_matrix
from features.lexical import FEATURE_NAMES

DEFAULT_MODEL_DIR = Path("models/rf_fs1.0_20261221_dc")
DEFAULT_LOCK = Path("results/dm5/TEST_USED.lock.json")
PRIORS = {"1:100": prior_from_odds(100), "1:10000": prior_from_odds(10000)}
SRC_GT, SRC_LAB = "graphtunnel_benign", "lab_benign"


class FrozenCheckError(RuntimeError):
    """Model/thresholds/split do not match the frozen manifest."""


class TestAlreadyUsedError(RuntimeError):
    """The test sets were already evaluated once."""


# ----------------------------------------------------------------- guards
def _sha256(p: Path) -> str:
    from ml.train import _sha256 as s
    return s(Path(p))


def verify_frozen(model_dir: Path, split_file: Path | None = None, lock: Path | None = DEFAULT_LOCK,
                  require_unused: bool = True) -> dict:
    mp = Path(model_dir) / "manifest.json"
    man = json.loads(mp.read_text(encoding="utf-8"))
    fr = man.get("frozen")
    if not fr:
        raise FrozenCheckError("manifest has no 'frozen' block: run ml.freeze first")
    if require_unused and (man.get("test_split_used") or (lock is not None and Path(lock).exists())):
        raise TestAlreadyUsedError(f"test sets already used (manifest test_split_used={man.get('test_split_used')}, "
                                   f"lock={lock}); a second test run is refused")
    sha = _sha256(Path(model_dir) / "model.joblib")
    if sha != fr["model_sha256"] or sha != man.get("model_sha256"):
        raise FrozenCheckError(f"model.joblib sha256 {sha} != frozen {fr['model_sha256']}")
    for k in ("t_med", "t_high"):
        if float(man["thresholds"][k]) != float(fr["thresholds"][k]):
            raise FrozenCheckError(f"threshold {k} {man['thresholds'][k]} != frozen {fr['thresholds'][k]}")
    if list(man["feature_names"]) != list(FEATURE_NAMES) or list(fr["feature_names"]) != list(FEATURE_NAMES):
        raise FrozenCheckError("feature names differ from the contract")
    if split_file is not None and _sha256(split_file) != fr["split_file_sha256"]:
        raise FrozenCheckError(f"split file {split_file} sha256 differs from the frozen one")
    return man


def mark_test_used(model_dir: Path, info: dict, lock: Path | None = DEFAULT_LOCK) -> None:
    mp = Path(model_dir) / "manifest.json"
    man = json.loads(mp.read_text(encoding="utf-8"))
    man["test_split_used"] = True
    man.setdefault("test_run", {}).update(info)
    mp.write_text(json.dumps(man, indent=1, default=str), encoding="utf-8")
    if lock is not None:
        Path(lock).parent.mkdir(parents=True, exist_ok=True)
        Path(lock).write_text(json.dumps({"model_dir": str(model_dir), **man["test_run"]}, indent=1, default=str),
                              encoding="utf-8")


# ----------------------------------------------------------------- metrics
def _rate(k: int, n: int) -> dict:
    lo, hi = wilson_interval(k, n)
    return {"k": int(k), "n": int(n), "rate": (k / n) if n else float("nan"), "wilson95": [lo, hi]}


def _safe_sub(s: str, n: int = 60) -> str:
    s = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in s)
    return s if len(s) <= n else s[:n] + "..."


def evaluate_sets(m: pd.DataFrame, s: np.ndarray, t_med: float, t_high: float, sets: dict[str, np.ndarray],
                  benign_mask: np.ndarray, pos_masks: dict[str, np.ndarray]) -> dict:
    """Generic report. `sets` = named row masks for combined metrics; benign by source; positives by family."""
    y = m["label"].to_numpy()
    src = m["source"].to_numpy()
    out: dict = {"thresholds": {"t_med": t_med, "t_high": t_high}, "benign": {}, "families": {}, "combined": {}}
    for name, mask in (("all_benign", benign_mask), (SRC_GT, benign_mask & (src == SRC_GT)),
                       (SRC_LAB, benign_mask & (src == SRC_LAB))):
        n = int(mask.sum())
        if n == 0:
            continue
        out["benign"][name] = {tn: _rate(int((s[mask] >= t).sum()), n) for tn, t in (("t_med", t_med), ("t_high", t_high))}
        out["benign"][name]["score_quantiles_50_90_99"] = [float(x) for x in np.quantile(s[mask], [.5, .9, .99])]
    for fam, mask in pos_masks.items():
        n = int(mask.sum())
        both = mask | benign_mask
        out["families"][fam] = {
            **{tn: _rate(int((s[mask] >= t).sum()), n) for tn, t in (("t_med", t_med), ("t_high", t_high))},
            "vs_benign": ranking_metrics(y[both], s[both]),
            "score_quantiles_1_10_50": [float(x) for x in np.quantile(s[mask], [.01, .1, .5])],
        }
        fpr = {tn: out["benign"]["all_benign"][tn]["rate"] for tn in ("t_med", "t_high")}
        out["families"][fam]["precision_at_prevalence"] = {
            tn: {p: precision_at_prevalence(out["families"][fam][tn]["rate"], fpr[tn], pi) for p, pi in PRIORS.items()}
            for tn in ("t_med", "t_high")}
    for name, mask in sets.items():
        yy, ss = y[mask], s[mask]
        r = {"rows": {"pos": int(yy.sum()), "neg": int((yy == 0).sum())}, **ranking_metrics(yy, ss)}
        for tn, t in (("t_med", t_med), ("t_high", t_high)):
            a = at_threshold(yy, ss, t)
            a["confusion_matrix"] = {"rows_true_cols_pred": [[a["tn"], a["fp"]], [a["fn"], a["tp"]]],
                                     "labels": ["benign(0)", "tunnel(1)"]}
            a["precision_at_prevalence_COMPUTED_NOT_MEASURED"] = {
                p: precision_at_prevalence(a["recall"], a["fpr"], pi) for p, pi in PRIORS.items()}
            fam_recalls = [out["families"][f][tn]["rate"] for f in pos_masks
                           if (pos_masks[f] & mask).any()]
            a["family_macro_recall"] = float(np.mean(fam_recalls)) if fam_recalls else float("nan")
            a["precision_at_prevalence_macro_recall"] = {
                p: precision_at_prevalence(a["family_macro_recall"], a["fpr"], pi) for p, pi in PRIORS.items()}
            r[f"at_{tn}"] = a
        out["combined"][name] = r
    return out


def examples_and_feature_shift(m: pd.DataFrame, s: np.ndarray, X: np.ndarray, t: float,
                               pos_masks: dict[str, np.ndarray], Xtr: np.ndarray, ytr: np.ndarray,
                               fam_tr: np.ndarray, seed: int = 1234, k: int = 5) -> dict:
    rng = np.random.default_rng(seed)
    sub = m["sub"].to_numpy()
    pos_tr = Xtr[ytr == 1]
    neg_tr = Xtr[ytr == 0]
    med_pos, med_neg = np.median(pos_tr, 0), np.median(neg_tr, 0)
    sd_pos = pos_tr.std(0)
    out = {}
    for fam, mask in pos_masks.items():
        idx = np.nonzero(mask)[0]
        miss, hit = idx[s[idx] < t], idx[s[idx] >= t]
        pick = lambda a: [_safe_sub(sub[i]) for i in rng.choice(a, size=min(k, len(a)), replace=False)] if len(a) else []
        Xf = X[idx]
        med_f = np.median(Xf, 0)
        z = (med_f - med_pos) / np.where(sd_pos > 0, sd_pos, 1.0)
        order = np.argsort(-np.abs(z))[:5]
        # nearest training family by median-profile distance (standardised)
        dists = {}
        for f in sorted(set(fam_tr[ytr == 1])):
            mf = np.median(Xtr[(ytr == 1) & (fam_tr == f)], 0)
            dists[f] = float(np.sqrt((((med_f - mf) / np.where(sd_pos > 0, sd_pos, 1.0)) ** 2).mean()))
        dists["(train benign)"] = float(np.sqrt((((med_f - med_neg) / np.where(sd_pos > 0, sd_pos, 1.0)) ** 2).mean()))
        out[fam] = {
            "n": int(len(idx)), "missed_at_t_med": int(len(miss)), "caught_at_t_med": int(len(hit)),
            "examples_missed": pick(miss), "examples_caught": pick(hit),
            "top_shifted_features_vs_train_positives": [
                {"feature": FEATURE_NAMES[j], "family_median": float(med_f[j]), "train_pos_median": float(med_pos[j]),
                 "train_benign_median": float(med_neg[j]), "z_vs_train_pos_sd": float(z[j])} for j in order],
            "median_profile_distance_to": dict(sorted(dists.items(), key=lambda kv: kv[1])),
        }
        if len(miss) and len(hit):
            dz = (np.median(X[miss], 0) - np.median(X[hit], 0)) / np.where(sd_pos > 0, sd_pos, 1.0)
            o2 = np.argsort(-np.abs(dz))[:3]
            out[fam]["missed_vs_caught_top_features"] = [
                {"feature": FEATURE_NAMES[j], "missed_median": float(np.median(X[miss][:, j])),
                 "caught_median": float(np.median(X[hit][:, j]))} for j in o2]
    return out


def timing(model, qnames: list[str], n_batch: int = 10000, n_single: int = 300) -> dict:
    qn = pd.DataFrame({"qname": qnames[:n_batch]})
    out = {"hardware": {"cpu": platform.processor(), "logical_cpus": os.cpu_count(), "os": platform.platform(),
                        "python": platform.python_version()}}
    for nj in (model.n_jobs, 1):
        model.n_jobs = nj
        t0 = time.perf_counter()
        Xb = feature_matrix(build_feature_frame(qn)).to_numpy(dtype=float)
        t1 = time.perf_counter()
        model.predict_proba(Xb)
        t2 = time.perf_counter()
        singles = []
        for q in qnames[:n_single]:
            a = time.perf_counter()
            model.predict_proba(feature_matrix(build_feature_frame(pd.DataFrame({"qname": [q]}))).to_numpy(dtype=float))
            singles.append(time.perf_counter() - a)
        out[f"n_jobs={nj}"] = {
            "batch_rows": len(qn), "batch_features_ms_per_query": 1000 * (t1 - t0) / len(qn),
            "batch_predict_ms_per_query": 1000 * (t2 - t1) / len(qn),
            "single_query_ms_median": 1000 * float(np.median(singles)),
            "single_query_ms_p95": 1000 * float(np.quantile(singles, .95)), "single_queries": len(singles)}
    return out


# ----------------------------------------------------------------- main
def main(argv=None) -> int:
    import joblib
    from ml.train import _json_default, load_pool
    ap = argparse.ArgumentParser()
    ap.add_argument("--model-dir", type=Path, default=DEFAULT_MODEL_DIR)
    ap.add_argument("--split-file", type=Path, default=Path("data/processed/split_assignments_dc.parquet"))
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--dry-run-on-val", action="store_true")
    args = ap.parse_args(argv)
    dry = args.dry_run_on_val
    args.out = args.out or Path("results/dm5/" + ("dm5_dryrun_val.json" if dry else "dm5_test_results.json"))
    man = verify_frozen(args.model_dir, args.split_file, require_unused=True)
    fr = man["frozen"]
    t_med, t_high = float(fr["thresholds"]["t_med"]), float(fr["thresholds"]["t_high"])
    model_path = args.model_dir / "model.joblib"
    model = joblib.load(model_path)                       # hash verified above
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if not dry:
        if args.out.exists():
            raise TestAlreadyUsedError(f"{args.out} already exists")
        mark_test_used(args.model_dir, {"started_at": started, "status": "started", "script": "ml/evaluate.py"})

    # training reference (train split only) for the feature-shift analysis
    tr_meta, tr_X = load_pool(fr["split_file"], splits=("train",), www_rule=fr["www_rule"],
                              min_pos_sub_len=fr["min_pos_sub_len"])
    Xtr, ytr, fam_tr = tr_X.to_numpy(dtype=float), tr_meta["label"].to_numpy(), tr_meta["tool_family"].to_numpy()

    a = pd.read_parquet(args.split_file)
    if dry:
        m = a[a["split"] == "val"].reset_index(drop=True)
        pos_split, benign_split, rob = "val", "val", None
    else:
        m = a[a["split"].isin(["test", "test_unknown", "robustness"])].reset_index(drop=True)
        pos_split, benign_split, rob = "test_unknown", "test", "robustness"
    assert not (m["split"] == "robustness_excluded_overlap").any()
    X = feature_matrix(build_feature_frame(m[["qname"]])).to_numpy(dtype=float)
    t0 = time.perf_counter()
    s = model.predict_proba(X)[:, 1]
    score_seconds = time.perf_counter() - t0
    y = m["label"].to_numpy()
    sp = m["split"].to_numpy()
    benign = (y == 0) & (sp == benign_split)
    pos_masks = {f: (y == 1) & (sp == pos_split) & (m["tool_family"].to_numpy() == f)
                 for f in sorted(m.loc[(y == 1) & (sp == pos_split), "tool_family"].unique())}
    sets = {"combined_test_benign_plus_test_unknown": benign | ((y == 1) & (sp == pos_split))}
    res = {"dry_run_on_val": dry, "started_at": started, "model_id": man["model_id"],
           "model_sha256": fr["model_sha256"], "model_bytes": model_path.stat().st_size,
           "split_file_sha256": fr["split_file_sha256"], "priors": PRIORS,
           "prevalence_formula": "precision = TPR*pi / (TPR*pi + FPR*(1-pi)); COMPUTED, NOT MEASURED",
           "rows": {f"{k[0]}|{k[1]}|{k[2]}": int(v) for k, v in
                    m.groupby(["split", "source", "label"]).size().items()},
           "main": evaluate_sets(m, s, t_med, t_high, sets, benign, pos_masks)}
    if rob:
        rb_pos = (sp == rob) & (y == 1)
        rb_neg = (sp == rob) & (y == 0)
        rm = {"crossEndPoint(" + f + ")": rb_pos & (m["tool_family"].to_numpy() == f)
              for f in sorted(m.loc[rb_pos, "tool_family"].unique())}
        r = evaluate_sets(m, s, t_med, t_high, {"robustness_crossEndPoint_vs_wildcard": rb_pos | rb_neg},
                          rb_neg, rm)
        r["benign"] = {"wildcard": r["benign"]["all_benign"]}
        res["robustness"] = r
        res["robustness"]["excluded_overlap_rows_not_scored"] = int((a["split"] == "robustness_excluded_overlap").sum())
    res["examples_and_feature_shift_at_t_med"] = examples_and_feature_shift(m, s, X, t_med, pos_masks, Xtr, ytr, fam_tr)
    timing_rows = benign | np.any(np.stack(list(pos_masks.values())), axis=0)
    res["timing"] = {"scoring_all_rows_seconds": score_seconds, "rows": len(m),
                     **timing(model, m.loc[timing_rows, "qname"].sample(frac=1, random_state=1).tolist())}
    res["finished_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(res, indent=1, default=_json_default), encoding="utf-8")
    if not dry:
        mark_test_used(args.model_dir, {"finished_at": res["finished_at"], "status": "finished",
                                        "results": str(args.out).replace("\\", "/"),
                                        "results_sha256": _sha256(args.out)})
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
