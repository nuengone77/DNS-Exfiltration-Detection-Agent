"""DM-4c synthetic loader, cap, syn split guards and leave-one-group-out thresholds.
Synthetic toy rows only (.test names); no real data.

Run: .venv/Scripts/python -m unittest tests.test_ml_synthetic -v
"""
import random
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

from ml import synthetic as SY
from ml import train as T


def gen_rows(profile_id, names, seqs=None):
    n = len(names)
    return pd.DataFrame({"qname": names, "profile_id": profile_id, "encoding": "hex",
                         "session_id": "abcd1234", "seq": seqs if seqs is not None else list(range(n)),
                         "payload_kind": "random", "zone": "exfil-lab.test", "seed": 1})


def toy_dc():
    rows = []
    for f, n in (("famA", 30), ("famB", 25)):
        for i in range(n):
            sub = f"{f.lower()}longpayload{i:04d}"
            rows.append((f"{sub}.tun.tk", sub, "tun.tk", 1, "graphtunnel_tunnel", f, f"fam:{f}", "train"))
    for i in range(20):
        sub = f"dnspotlongpayload{i:04d}"
        rows.append((f"{sub}.tun.tk", sub, "tun.tk", 1, "graphtunnel_tunnel", "dnspot", "fam:dnspot", "val"))
    for d in range(30):
        for j in range(3):
            src = "graphtunnel_benign" if d % 2 else "lab_benign"
            sp = "train" if d < 20 else ("val" if d < 25 else "test")
            rows.append((f"h{j}.dom{d}.com", f"h{j}", f"dom{d}.com", 0, src, None, f"dom:dom{d}.com", sp))
    df = pd.DataFrame(rows, columns=["qname", "sub", "registered_domain", "label", "source", "tool_family", "group", "split"])
    df["qname_orig"] = df["qname"]
    df["meta_session"] = None
    df["www_rule"] = "drop_and_strip"
    df["min_pos_sub_len"] = 10
    return df


class TestLoader(unittest.TestCase):
    def test_rows_and_filters(self):
        g = gen_rows("P05_s32_plain", ["abcdefghijk.exfil-lab.test",      # 11 chars -> kept
                                       "abcdefghij.exfil-lab.test",       # 10 chars -> dropped (data-carrying rule)
                                       "abcdefghijklm.www.exfil-lab.test",  # trailing .www stripped -> 13 chars, kept
                                       "abcdefghijk.exfil-lab.test"])     # duplicate -> removed
        r = SY.rows_from_generator(g)
        self.assertEqual(list(r["registered_domain"].unique()), ["exfil-lab.test"])
        self.assertEqual(r["sub"].iloc[0], "abcdefghijk")
        self.assertTrue((r["label"] == 1).all())
        self.assertEqual(r["tool_family"].iloc[0], "syn:P05_s32_plain")
        d, info = SY.prepare(r, "drop_and_strip", 10)
        self.assertEqual(sorted(d["sub"]), ["abcdefghijk", "abcdefghijklm"])
        self.assertEqual(info["pos_len_filter"]["positive_rows_dropped"], 1)
        self.assertEqual(info["dedupe_rows_removed"], 1)
        self.assertTrue((d["min_pos_sub_len"] == 10).all())
        self.assertIn("abcdefghijklm.exfil-lab.test", set(d["qname"]))

    def test_non_test_zone_refused(self):
        with self.assertRaises(ValueError):
            SY.rows_from_generator(gen_rows("P05_s32_plain", ["abcdefghijkl.example.com"]))

    def test_cap_deterministic(self):
        rows = []
        for p in ("P01_s8_seq_sess", "P02_s12_seq_sess"):
            rows.append(gen_rows(p, [f"{p[:3].lower()}payload{i:05d}.exfil-lab.test" for i in range(50)]))
        rows.append(gen_rows("P13_s20_4lab", [f"p13payload{i:05d}x.exfil-lab.test" for i in range(5)]))
        d, _ = SY.prepare(SY.rows_from_generator(pd.concat(rows, ignore_index=True)))
        k1, i1 = SY.cap_mask(d, 60)
        k2, _ = SY.cap_mask(d, 60)
        np.testing.assert_array_equal(k1, k2)
        shuffled = d.sample(frac=1, random_state=3).reset_index(drop=True)
        k3, _ = SY.cap_mask(shuffled, 60)
        self.assertEqual(set(d.loc[k1, "qname"]), set(shuffled.loc[k3, "qname"]))   # row order does not matter
        self.assertEqual(i1["per_profile_cap"], 20)
        self.assertEqual(i1["by_profile"]["P13_s20_4lab"]["kept"], 5)               # fewer rows -> all kept
        self.assertEqual(i1["kept_total"], 45)


class TestSynSplit(unittest.TestCase):
    def build(self):
        syn = pd.concat([gen_rows("P05_s32_plain", [f"syndatapayload{i:04d}.exfil-lab.test" for i in range(40)]),
                         gen_rows("P03_s16_seqdash", [f"{i}-heldinsample{i:04d}.cdn-like.test" for i in range(10)])],
                        ignore_index=True)
        hold = gen_rows("P03_s16_seqdash", [f"{i}-holdoutpayload{i:04d}.cdn-like.test" for i in range(15)])
        s, _ = SY.prepare(SY.rows_from_generator(syn))
        h, _ = SY.prepare(SY.rows_from_generator(hold))
        return SY.build_syn_assignments(toy_dc(), s, h, cap_total=30)

    def test_holdout_split_and_refusal(self):
        out, info = self.build()
        self.assertFalse((out.loc[out.split == "train", "profile_id"] == "P03_s16_seqdash").any())
        self.assertEqual(int((out.split == SY.SPLIT_HOLDOUT).sum()), 15)
        self.assertEqual(int(((out.split == "train") & (out.source == SY.SYN_SOURCE)).sum()), 30)
        self.assertEqual(int((out.split == SY.SPLIT_OVER_CAP).sum()), 10)
        # benign and GraphTunnel rows unchanged
        dc = toy_dc()
        self.assertEqual(sorted(out.loc[out.source != SY.SYN_SOURCE, "qname"].pipe(lambda q: q[~q.str.endswith(".test")])),
                         sorted(dc["qname"]))
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "syn.parquet"
            out.to_parquet(p, index=False)
            with self.assertRaises(PermissionError):
                T.load_pool(p, splits=(SY.SPLIT_HOLDOUT,), www_rule="drop_and_strip", min_pos_sub_len=10)
            with self.assertRaises(PermissionError):
                T.load_pool(p, splits=("train", SY.SPLIT_OVER_CAP), www_rule="drop_and_strip", min_pos_sub_len=10)
            meta, _ = T.load_pool(p, www_rule="drop_and_strip", min_pos_sub_len=10)
            self.assertFalse(meta["split"].isin([SY.SPLIT_HOLDOUT, SY.SPLIT_OVER_CAP]).any())
            self.assertFalse(meta["profile_id"].isin(SY.HOLDOUT_PROFILES).any())

    def test_check_detects_crossing(self):
        out, _ = self.build()
        bad = out.copy()
        i = bad.index[(bad.split == "train") & (bad.source == SY.SYN_SOURCE)][0]
        bad.loc[len(bad)] = bad.loc[i]
        bad.loc[len(bad) - 1, "split"] = "val"
        with self.assertRaises(AssertionError):
            SY.check_syn_split(bad)


class TestStripMeta(unittest.TestCase):
    def test_layouts(self):
        rng = random.Random(0)
        self.assertEqual(SY.strip_meta("d75fdbb5.0.56mf111m", "P01_s8_seq_sess", "remove", rng), "d75fdbb5")
        self.assertEqual(SY.strip_meta("up.4cquwmjixinofk82q5lz.0", "P08_s20_pfx_up", "remove", rng),
                         "up.4cquwmjixinofk82q5lz")                         # fixed prefix stays
        self.assertEqual(SY.strip_meta("2-a7hujytx-3237302c", "P15_s40_seqsess_dash", "remove", rng), "3237302c")
        r = SY.strip_meta("d75fdbb5.0.56mf111m", "P01_s8_seq_sess", "randomize", rng).split(".")
        self.assertEqual(r[0], "d75fdbb5")
        self.assertTrue(r[1].isdigit())
        self.assertEqual(len(r[2]), 8)
        # a partial last name with fewer data labels still maps (multi-label profile)
        self.assertEqual(SY.strip_meta("aaaaaaaaaaaaaaaa.7", "P10_s16_2lab", "remove", rng), "aaaaaaaaaaaaaaaa")


class ScoreIsFirstColumn:
    """Dummy estimator: the score is feature column 0 (so thresholds can be checked by hand)."""
    def fit(self, X, y):
        return self

    def predict_proba(self, X):
        return np.c_[1 - X[:, 0], X[:, 0]]


class TestLogoThreshold(unittest.TestCase):
    def test_per_fold_threshold_on_fold_benign(self):
        from ml.train_syn import logo_eval
        # 3 positive groups; benign of 300 rows on 150 registered domains -> 3 benign folds of ~100 rows
        rows, X = [], []
        for gi, (g, sc) in enumerate((("famA", 0.9), ("famB", 0.5), ("syn:P05_s32_plain", 0.95))):
            for i in range(20):
                rows.append((1, g, f"fam:{g}", "graphtunnel_tunnel" if gi < 2 else "synthetic"))
                X.append(sc)
        rng = np.random.default_rng(0)
        for d in range(150):
            for j in range(2):
                rows.append((0, None, f"dom:d{d}.com", "graphtunnel_benign" if d % 2 else "lab_benign"))
                X.append(rng.uniform(0, 0.8))
        m = pd.DataFrame(rows, columns=["label", "tool_family", "group", "source"])
        Xa = np.c_[np.array(X), np.zeros(len(X))]
        y = m["label"].to_numpy()
        folds = T.cv_folds(m, 7)
        self.assertEqual(len(folds), 3)
        r = logo_eval(lambda: ScoreIsFirstColumn(), Xa, y, m, folds)
        for f, (a, b, g) in zip(r["folds"], folds):
            neg = np.sort(Xa[b][y[b] == 0, 0])
            # hand rule: lowest candidate threshold with FPR <= 1% among this fold's scores only
            cand = np.unique(Xa[b][:, 0])
            ok = [t for t in cand if (neg >= t).mean() <= 0.01 + 1e-12]
            self.assertAlmostEqual(f["t_fpr1"], min(ok))
            self.assertAlmostEqual(f["recall_at_fpr1"], float((Xa[b][y[b] == 1, 0] >= min(ok)).mean()))
        by = {f["held_out_family"]: f["recall_at_fpr1"] for f in r["folds"]}
        self.assertEqual(by["famA"], 1.0)              # 0.9 above every benign (max 0.8)
        self.assertEqual(by["famB"], 0.0)              # 0.5 is inside the benign range
        self.assertEqual(r["worst"]["group"], "famB")
        self.assertAlmostEqual(r["mean_recall_at_fpr1"], 2 / 3)


if __name__ == "__main__":
    unittest.main()
