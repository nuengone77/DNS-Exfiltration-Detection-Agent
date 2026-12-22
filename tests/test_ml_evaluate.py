"""DM-5 guards and prevalence math. Synthetic files in a temp dir only; no real data, no test split.

Run: .venv/Scripts/python -m unittest tests.test_ml_evaluate -v
"""
import json
import math
import tempfile
import unittest
from pathlib import Path

import numpy as np

from eval.metrics import (precision_at_prevalence, prior_from_odds, select_t_high_prevalence,
                          wilson_interval)
from features.lexical import FEATURE_NAMES
from ml import evaluate as E
from ml.train import _sha256


def make_frozen_dir(td: Path) -> tuple[Path, Path]:
    d = td / "model"
    d.mkdir()
    (d / "model.joblib").write_bytes(b"not really a model, never loaded by verify_frozen")
    split = td / "split.parquet"
    split.write_bytes(b"dummy split bytes")
    sha = _sha256(d / "model.joblib")
    thr = {"t_med": 0.0588, "t_high": 0.6306}
    man = {"model_id": "toy", "model_sha256": sha, "thresholds": dict(thr), "feature_names": list(FEATURE_NAMES),
           "test_split_used": False,
           "frozen": {"model_sha256": sha, "thresholds": dict(thr), "feature_names": list(FEATURE_NAMES),
                      "split_file_sha256": _sha256(split)}}
    (d / "manifest.json").write_text(json.dumps(man), encoding="utf-8")
    return d, split


class TestGuards(unittest.TestCase):
    def test_ok_then_hash_mismatch_refused(self):
        with tempfile.TemporaryDirectory() as td:
            d, split = make_frozen_dir(Path(td))
            lock = Path(td) / "lock.json"
            E.verify_frozen(d, split, lock=lock)                       # passes untouched
            (d / "model.joblib").write_bytes(b"tampered")
            with self.assertRaises(E.FrozenCheckError):
                E.verify_frozen(d, split, lock=lock)

    def test_threshold_or_split_change_refused(self):
        with tempfile.TemporaryDirectory() as td:
            d, split = make_frozen_dir(Path(td))
            lock = Path(td) / "lock.json"
            man = json.loads((d / "manifest.json").read_text())
            man["thresholds"]["t_high"] = 0.5
            (d / "manifest.json").write_text(json.dumps(man))
            with self.assertRaises(E.FrozenCheckError):
                E.verify_frozen(d, split, lock=lock)
        with tempfile.TemporaryDirectory() as td:
            d, split = make_frozen_dir(Path(td))
            split.write_bytes(b"other split")
            with self.assertRaises(E.FrozenCheckError):
                E.verify_frozen(d, split, lock=Path(td) / "lock.json")

    def test_not_frozen_refused(self):
        with tempfile.TemporaryDirectory() as td:
            d, split = make_frozen_dir(Path(td))
            man = json.loads((d / "manifest.json").read_text())
            del man["frozen"]
            (d / "manifest.json").write_text(json.dumps(man))
            with self.assertRaises(E.FrozenCheckError):
                E.verify_frozen(d, split, lock=Path(td) / "lock.json")

    def test_second_test_run_refused(self):
        with tempfile.TemporaryDirectory() as td:
            d, split = make_frozen_dir(Path(td))
            lock = Path(td) / "lock.json"
            E.mark_test_used(d, {"started_at": "2026-12-21T00:00:00+00:00", "status": "started"}, lock=lock)
            man = json.loads((d / "manifest.json").read_text())
            self.assertTrue(man["test_split_used"])
            self.assertEqual(man["test_run"]["started_at"], "2026-12-21T00:00:00+00:00")
            self.assertTrue(lock.exists())
            with self.assertRaises(E.TestAlreadyUsedError):
                E.verify_frozen(d, split, lock=lock)
            # the lock alone is enough, even if someone resets the manifest flag
            man["test_split_used"] = False
            (d / "manifest.json").write_text(json.dumps(man))
            with self.assertRaises(E.TestAlreadyUsedError):
                E.verify_frozen(d, split, lock=lock)


class TestPrevalence(unittest.TestCase):
    def test_formula_hand_computed(self):
        self.assertAlmostEqual(prior_from_odds(100), 1 / 101)
        self.assertAlmostEqual(prior_from_odds(10000), 1 / 10001)
        # TPR 0.9, FPR 0.01, pi = 1/101: 0.9/101 / (0.9/101 + 0.01*100/101) = 0.9 / 1.9
        self.assertAlmostEqual(precision_at_prevalence(0.9, 0.01, 1 / 101), 0.9 / 1.9)
        self.assertAlmostEqual(precision_at_prevalence(0.9, 0.01, 1 / 101), 0.4736842105, places=9)
        # pi = 1/10001: 0.9 / (0.9 + 0.01*10000) = 0.9 / 100.9
        self.assertAlmostEqual(precision_at_prevalence(0.9, 0.01, 1 / 10001), 0.9 / 100.9)
        self.assertAlmostEqual(precision_at_prevalence(1.0, 0.0, 1 / 101), 1.0)
        self.assertTrue(math.isnan(precision_at_prevalence(0.0, 0.0, 1 / 101)))

    def test_select_t_high_prevalence(self):
        y = np.array([1, 1, 0, 1, 0, 0, 1, 0, 0, 0])
        s = np.array([.9, .8, .7, .6, .5, .4, .3, .2, .1, .05])
        # P=4, N=6. pi=1/101: only thresholds with FP=0 reach 0.95 -> lowest is 0.8
        self.assertAlmostEqual(select_t_high_prevalence(y, s, 1 / 101, 0.95), 0.8)
        # pi=0.5, min 0.7: t=0.6 -> TPR .75, FPR 1/6 -> .818 ok; t=0.5 -> .75/(.75+.3333) = .692 fails
        self.assertAlmostEqual(select_t_high_prevalence(y, s, 0.5, 0.7), 0.6)
        self.assertEqual(select_t_high_prevalence(y, s, 1e-9, 0.95), 0.8)   # FP=0 points always qualify
        y2 = np.array([0, 1])
        s2 = np.array([0.9, 0.1])                                          # every threshold with TP has FP
        self.assertEqual(select_t_high_prevalence(y2, s2, 1 / 101, 0.95), math.inf)

    def test_wilson(self):
        lo, hi = wilson_interval(0, 296)
        self.assertEqual(lo, 0.0)
        self.assertAlmostEqual(hi, 1.959963984540054 ** 2 / (296 + 1.959963984540054 ** 2))
        lo, hi = wilson_interval(148, 296)
        self.assertLess(lo, 0.5)
        self.assertGreater(hi, 0.5)
        self.assertAlmostEqual(lo + hi, 1.0)


if __name__ == "__main__":
    unittest.main()
