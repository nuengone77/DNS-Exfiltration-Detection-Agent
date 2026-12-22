"""DM-4d: strip meta labels + re-filter, synthetic weighting, weighted fit, GraphTunnel-only folds.
Synthetic toy rows only (.test names).

Run: .venv/Scripts/python -m unittest tests.test_ml_syn2 -v
"""
import unittest

import numpy as np
import pandas as pd

from ml import synthetic as SY
from ml import train_syn2 as S2


def gen(profile_id, names):
    return pd.DataFrame({"qname": names, "profile_id": profile_id, "encoding": "hex", "session_id": "s",
                         "seq": range(len(names)), "payload_kind": "random"})


class TestStripRefilter(unittest.TestCase):
    def rows(self):
        g = pd.concat([
            gen("P01_s8_seq_sess", ["d75fdbb5.0.56mf111m.exfil-lab.test"]),          # data 8 chars -> dropped after strip
            gen("P02_s12_seq_sess", ["uei9722qvieg.0.fjr1pfu0.cdn-like.test",          # kept, meta removed
                                     "uei9722qvieg.5.abcd1234.cdn-like.test",          # same data chunk -> dedupe
                                     "zzzzzzzzzzzz.1.fjr1pfu0.cdn-like.test"]),
            gen("P08_s20_pfx_up", ["up.4cquwmjixinofk82q5lz.0.cdn-like.test"]),       # prefix stays
            gen("P15_s40_seqsess_dash", ["2-a7hujytx-3237302c6572720a352c.exfil-lab.test"]),
        ], ignore_index=True)
        d, _ = SY.prepare(SY.rows_from_generator(g))
        return d

    def test_strip_refilter_dedupe(self):
        d, info = SY.strip_and_refilter(self.rows(), 10)
        q = dict(zip(d["qname"], d["qname_orig"]))
        self.assertNotIn("P01_s8_seq_sess", set(d["profile_id"]))                     # 8-char data dropped
        self.assertEqual(info["by_profile"]["P01_s8_seq_sess"], {"before": 1, "after_refilter": 0, "after_dedupe": 0})
        self.assertEqual(info["by_profile"]["P02_s12_seq_sess"], {"before": 3, "after_refilter": 3, "after_dedupe": 2})
        self.assertIn("uei9722qvieg.cdn-like.test", q)
        self.assertTrue(q["uei9722qvieg.cdn-like.test"].startswith("uei9722qvieg."))  # original kept in qname_orig
        self.assertIn("up.4cquwmjixinofk82q5lz.cdn-like.test", q)                    # prefix kept, seq removed
        self.assertIn("3237302c6572720a352c.exfil-lab.test", q)                      # dash meta removed
        self.assertTrue((d["sub"].str.len() > 10).all())
        self.assertFalse(d["qname"].duplicated().any())
        from common.domain import split_qname
        for qq, sb in zip(d["qname"], d["sub"]):
            self.assertEqual(split_qname(qq).sub, sb)                               # features see the stripped sub
        self.assertEqual(info["dropped_by_refilter"], 1)
        self.assertEqual(info["dedupe_removed"], 1)

    def test_holdout_refused(self):
        d, _ = SY.prepare(SY.rows_from_generator(gen("P03_s16_seqdash", ["0-fzk6xpc9wh8wj5lt.cdn-like.test"])))
        with self.assertRaises(ValueError):
            SY.strip_and_refilter(d, 10)


class TestWeights(unittest.TestCase):
    def test_ratio(self):
        src = np.array(["graphtunnel_tunnel"] * 30 + ["synthetic"] * 120 + ["lab_benign"] * 50)
        w = S2.synthetic_weights(src, 0.5)
        self.assertAlmostEqual(w[src == "synthetic"].sum(), 0.5 * w[src == "graphtunnel_tunnel"].sum())
        self.assertTrue((w[src != "synthetic"] == 1).all())
        np.testing.assert_array_equal(S2.synthetic_weights(src, None), np.ones(len(src)))
        np.testing.assert_array_equal(S2.synthetic_weights(src[src != "synthetic"], 0.5), np.ones(80))
        with self.assertRaises(ValueError):
            S2.synthetic_weights(np.array(["synthetic", "lab_benign"]), 0.5)

    def test_weighted_fit_equals_duplication_for_lr(self):
        rng = np.random.default_rng(0)
        X = rng.normal(size=(60, 3))
        y = (X[:, 0] + 0.3 * rng.normal(size=60) > 0).astype(int)
        w = np.ones(60)
        w[:10] = 2.0
        m1 = S2.fit_weighted(S2.make_lr({"C": 1.0, "class_weight": None}, 0), X, y, w)
        Xd, yd = np.vstack([X, X[:10]]), np.r_[y, y[:10]]
        # the pipeline scales unweighted, so compare the LR step on pre-scaled data
        from sklearn.linear_model import LogisticRegression
        from sklearn.preprocessing import StandardScaler
        Z = StandardScaler().fit(X).transform(X)
        a = LogisticRegression(C=1.0, max_iter=5000).fit(Z, y, sample_weight=w).coef_
        b = LogisticRegression(C=1.0, max_iter=5000).fit(np.vstack([Z, Z[:10]]), yd).coef_
        np.testing.assert_allclose(a, b, atol=1e-4)
        np.testing.assert_allclose(m1.named_steps["lr"].coef_, a, atol=1e-6)     # weights reached the LR step
        m0 = S2.fit_weighted(S2.make_lr({"C": 1.0, "class_weight": None}, 0), X, y, np.ones(60))
        self.assertFalse(np.allclose(m0.named_steps["lr"].coef_, a))
        # RF and LightGBM accept the weights
        S2.fit_weighted(S2.make_rf({"n_estimators": 5, "max_depth": 3}, 0), X, y, w)
        S2.fit_weighted(S2.make_gbm({"n_estimators": 5, "num_leaves": 4}, 0), X, y, w)


class TestGt4Folds(unittest.TestCase):
    def test_synthetic_always_train(self):
        rows = []
        for f in ("fa", "fb", "fc", "fd"):
            rows += [(1, f, f"fam:{f}", "graphtunnel_tunnel")] * 10
        rows += [(1, "syn:P05_s32_plain", "syn:P05_s32_plain", "synthetic")] * 8
        for d in range(40):
            rows.append((0, None, f"dom:d{d}.com", "graphtunnel_benign"))
        m = pd.DataFrame(rows, columns=["label", "tool_family", "group", "source"])
        f4 = S2.gt4_folds(m, 3)
        self.assertEqual(sorted(g for _, _, g in f4), ["fa", "fb", "fc", "fd"])
        syn = set(np.nonzero((m.source == "synthetic").to_numpy())[0])
        for a, b, g in f4:
            self.assertTrue(syn <= set(a))
            self.assertFalse(syn & set(b))
            self.assertFalse(set(a) & set(b))


if __name__ == "__main__":
    unittest.main()
