"""ml/train.py and ml/baselines.py on synthetic toy data.

Run: .venv/Scripts/python -m unittest tests.test_ml_train -v
"""
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

from features.lexical import FEATURE_NAMES
from ml import baselines, train


def toy_meta_X(seed=0, n=300):
    rng = np.random.default_rng(seed)
    y = np.r_[np.ones(n // 2, int), np.zeros(n - n // 2, int)]
    X = rng.normal(size=(n, len(FEATURE_NAMES)))
    X[y == 1, 0] += 1.5  # sub_len higher for positives
    fam = np.where(y == 1, np.array(["fa", "fb", "fc"])[np.arange(n) % 3], None)
    grp = np.where(y == 1, "fam:" + pd.Series(fam).fillna("").to_numpy(), [f"dom:d{i % 40}.com" for i in range(n)])
    meta = pd.DataFrame({"qname": [f"q{i}.x.com" for i in range(n)], "label": y, "tool_family": fam,
                         "group": grp, "source": np.where(y == 1, "graphtunnel_tunnel",
                                                         np.where(np.arange(n) % 2, "lab_benign", "graphtunnel_benign"))})
    return meta, X, y


class TestTrain(unittest.TestCase):
    def test_same_seed_same_predictions(self):
        meta, X, y = toy_meta_X()
        p = {"n_estimators": 20, "max_depth": None, "min_samples_leaf": 1, "max_features": "sqrt",
             "class_weight": None}
        a = train.make_rf(p, seed=42).fit(X, y).predict_proba(X)[:, 1]
        b = train.make_rf(p, seed=42).fit(X, y).predict_proba(X)[:, 1]
        np.testing.assert_array_equal(a, b)
        g1 = baselines.make_gbm({"n_estimators": 20, "num_leaves": 7}, 42).fit(X, y).predict_proba(X)[:, 1]
        g2 = baselines.make_gbm({"n_estimators": 20, "num_leaves": 7}, 42).fit(X, y).predict_proba(X)[:, 1]
        np.testing.assert_array_equal(g1, g2)

    def test_cv_folds_grouped(self):
        meta, X, y = toy_meta_X()
        folds = train.cv_folds(meta, seed=3)
        self.assertEqual([f for _, _, f in folds], ["fa", "fb", "fc"])
        g = meta["group"].to_numpy()
        for tr, te, fam in folds:
            self.assertFalse(set(g[tr]) & set(g[te]))
            self.assertEqual(set(meta.loc[te][meta.loc[te].label == 1].tool_family), {fam})
            self.assertGreater((y[te] == 0).sum(), 0)

    def test_load_pool_refuses_test(self):
        for bad in (("test",), ("train", "test_unknown"), ("robustness",)):
            with self.assertRaises(PermissionError):
                train.load_pool(Path("does_not_matter.parquet"), splits=bad)

    def test_load_pool_features_only(self):
        a = pd.DataFrame({"qname": ["abc.www.t.tk", "www.ex.com", "api.ex.com", "zz.www.t.tk"],
                          "sub": ["abc.www", "www", "api", "zz.www"],
                          "registered_domain": ["t.tk", "ex.com", "ex.com", "t.tk"],
                          "label": [1, 0, 0, 1], "source": ["graphtunnel_tunnel", "graphtunnel_benign", "lab_benign",
                                                            "graphtunnel_tunnel"],
                          "tool_family": ["f", None, None, "f"], "group": ["fam:f", "dom:ex.com", "dom:ex.com", "fam:f"],
                          "split": ["train", "train", "val", "test"], "meta_session": [None] * 4})
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "a.parquet"
            a.to_parquet(p, index=False)
            meta, X = train.load_pool(p, www_rule="keep", min_pos_sub_len=0)
            self.assertEqual(list(X.columns), list(FEATURE_NAMES))
            self.assertEqual(len(meta), 3)                  # test row never loaded
            meta2, X2 = train.load_pool(p, www_rule="drop_bare_www_neg", min_pos_sub_len=0)
            self.assertEqual(sorted(meta2.qname), ["abc.www.t.tk", "api.ex.com"])
            # a 'keep' file must not be loaded as drop_and_strip, and vice versa
            with self.assertRaises(ValueError):
                train.load_pool(p, www_rule="drop_and_strip", min_pos_sub_len=0)
            b = a.assign(www_rule="drop_and_strip")
            p2 = Path(td) / "b.parquet"
            b.to_parquet(p2, index=False)
            meta3, _ = train.load_pool(p2, www_rule="drop_and_strip", min_pos_sub_len=0)
            self.assertEqual(len(meta3), 3)
            with self.assertRaises(ValueError):
                train.load_pool(p2, www_rule="keep", min_pos_sub_len=0)
            # min_pos_sub_len must match the file mark (a file without the column = 0)
            with self.assertRaises(ValueError):
                train.load_pool(p2, www_rule="drop_and_strip", min_pos_sub_len=10)
            c = b.assign(min_pos_sub_len=10)
            p3 = Path(td) / "c.parquet"
            c.to_parquet(p3, index=False)
            meta4, _ = train.load_pool(p3, www_rule="drop_and_strip", min_pos_sub_len=10)
            self.assertEqual(len(meta4), 3)
            with self.assertRaises(ValueError):
                train.load_pool(p3, www_rule="drop_and_strip", min_pos_sub_len=0)

    def test_selection_by_recall_at_fpr1(self):
        # fold metric: threshold from held-out benign at FPR <= 1%, recall of held-out positives
        y = np.array([0] * 200 + [1] * 10)
        s = np.concatenate([np.linspace(0.0, 0.5, 199), [0.9], np.linspace(0.6, 0.95, 10)])
        t, rec, fpr = train.fold_recall_at_fpr(y, s)
        self.assertLessEqual(fpr, 0.01)
        self.assertAlmostEqual(t, 0.5)          # lowest t with FPR <= 1%: benign 0.5 and 0.9 = 2/200 = 1.0%
        self.assertAlmostEqual(rec, 1.0)
        res = [{"params": {"a": 1}, "cv_recall_at_fpr1_mean": 0.5, "cv_pr_auc_mean": 0.99, "cv_pr_auc_std": 0.0},
               {"params": {"a": 2}, "cv_recall_at_fpr1_mean": 0.7, "cv_pr_auc_mean": 0.90, "cv_pr_auc_std": 0.0},
               {"params": {"a": 3}, "cv_recall_at_fpr1_mean": 0.7, "cv_pr_auc_mean": 0.95, "cv_pr_auc_std": 0.0}]
        self.assertEqual(train.pick_best(res)["params"], {"a": 3})            # recall first, PR-AUC tie-break
        self.assertEqual(train.pick_best(res, "pr_auc")["params"], {"a": 1})  # old metric

    def test_forbidden_feature_names(self):
        with self.assertRaises(ValueError):
            train.check_feature_names(list(FEATURE_NAMES[:-1]) + ["registered_domain"])

    def test_rule_baseline(self):
        # columns: sub_len idx 0, sub_entropy idx 4
        X = np.zeros((6, len(FEATURE_NAMES)))
        X[:, 0] = [30, 25, 40, 3, 30, 8]
        X[:, 4] = [4.0, 3.6, 4.2, 1.0, 2.0, 3.9]
        y = np.array([1, 1, 1, 0, 0, 0])
        r = baselines.choose_rule(X, y, "med")
        # all 3 positives with no FP: e<=3.6 and L in (8, 25]; e must exceed 2.0 (the len-30 negative)
        # ties -> lowest e (2.05) then lowest L (9)
        self.assertEqual((r["tp"], r["fp"], r["e"], r["L"]), (3, 0, 2.05, 9))
        np.testing.assert_array_equal(baselines.rule_predict(X, r["e"], r["L"]), [1, 1, 1, 0, 0, 0])


if __name__ == "__main__":
    unittest.main()
