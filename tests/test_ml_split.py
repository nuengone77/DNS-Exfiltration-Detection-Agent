"""Toy split with repeated registered domains across both benign sources: no leakage.

Run: .venv/Scripts/python -m unittest tests.test_ml_split -v
Only synthetic rows; no real data.
"""
import unittest

import pandas as pd

from ml import split as S


def toy():
    gt_rows = []
    # positives: 5 families, all under one domain (like ggy666.tk)
    fams = {"famA": 30, "famB": 20, "famC": 12, "famD": 25, "famE": 13}
    for f, n in fams.items():
        for i in range(n):
            q = f"{f.lower()}{i:03d}x.www.tun.tk"
            gt_rows.append((q, "tun.tk", q[:-len(".tun.tk")], 1, "train_val", f))
    # GraphTunnel benign: 40 domains, 1-5 qnames each (repeated domains)
    for d in range(40):
        for j in range(1 + d % 5):
            q = f"h{j}.dom{d}.com"
            gt_rows.append((q, f"dom{d}.com", f"h{j}", 0, "train_val", None))
    # robustness rows, one duplicating a training qname
    gt_rows.append(("h0.dom1.com", "dom1.com", "h0", 0, "robustness", None))
    gt_rows.append(("w1.wild.net", "wild.net", "w1", 0, "robustness", None))
    gt_rows.append(("famA000x.www.tun.tk", "tun.tk", "fama000x.www", 1, "robustness", "andx"))
    gt_rows.append(("u1.www.tun.tk", "tun.tk", "u1.www", 1, "test_unknown", "unk"))
    gt = pd.DataFrame(gt_rows, columns=["qname", "registered_domain", "sub", "label", "role", "tool_family"])
    gt["qname"] = gt["qname"].str.lower()
    gt["sub"] = gt["sub"].str.lower()
    # lab benign: shares domains dom0..dom9 with GraphTunnel, plus own domains, plus one duplicate qname
    lab_rows = []
    for d in list(range(10)) + list(range(100, 130)):
        for j in range(3):
            q = f"lab{j}.dom{d}.com"
            lab_rows.append((q, f"dom{d}.com", f"lab{j}", 0, "round2"))
    lab_rows.append(("h0.dom2.com", "dom2.com", "h0", 0, "round3"))  # also in GraphTunnel
    lab = pd.DataFrame(lab_rows, columns=["qname", "registered_domain", "sub", "label", "meta_session"])
    return gt, lab


class TestSplit(unittest.TestCase):
    def test_no_group_or_qname_leakage(self):
        gt, lab = toy()
        out, info = S.build_assignments(gt, lab, seed=7, www_rule="keep")
        pool = out[out.split.isin(["train", "val", "test"])]
        # every group (registered domain for negatives, family for positives) in exactly one split
        self.assertTrue((pool.groupby("group")["split"].nunique() == 1).all())
        # a registered domain shared by both sources lands in one split for both
        d0 = pool[pool.registered_domain == "dom0.com"]
        self.assertEqual(set(d0.source), {S.SRC_GT_BENIGN, S.SRC_LAB_BENIGN})
        self.assertEqual(d0.split.nunique(), 1)
        # no qname in two splits (excluded rows aside) and no duplicates in the pool
        used = out[out.split != "robustness_excluded_overlap"]
        self.assertTrue((used.groupby("qname")["split"].nunique() == 1).all())
        self.assertFalse(pool.qname.duplicated().any())
        self.assertEqual(info["leakage_check"]["violations"], 0)

    def test_dedupe_and_robustness_exclusion(self):
        gt, lab = toy()
        out, info = S.build_assignments(gt, lab, seed=7, www_rule="keep")
        self.assertEqual(info["dedupe"]["lab_qnames_also_in_graphtunnel_benign_dropped_from_lab"], 1)
        ex = out[out.split == "robustness_excluded_overlap"]
        self.assertEqual(set(ex.qname), {"h0.dom1.com", "fama000x.www.tun.tk"})
        self.assertIn("w1.wild.net", set(out[out.split == "robustness"].qname))
        self.assertEqual(set(out[out.split == "test_unknown"].qname), {"u1.www.tun.tk"})

    def test_positive_family_split(self):
        gt, lab = toy()
        out, info = S.build_assignments(gt, lab, seed=7, www_rule="keep")
        # 100 positives, 15% = 15 -> closest family size is famE (13) vs famC (12): famE
        self.assertEqual(info["positives"]["val_family"], "famE")
        pos = out[(out.label == 1) & out.split.isin(["train", "val", "test"])]
        self.assertEqual(set(pos[pos.split == "val"].tool_family), {"famE"})
        self.assertNotIn("test", set(pos.split))

    def test_same_seed_same_hash_other_seed_differs(self):
        gt, lab = toy()
        a, ia = S.build_assignments(gt, lab, seed=7, www_rule="keep")
        b, ib = S.build_assignments(gt, lab, seed=7, www_rule="keep")
        c, ic = S.build_assignments(gt, lab, seed=8, www_rule="keep")
        self.assertEqual(ia["assignment_sha256"], ib["assignment_sha256"])
        self.assertNotEqual(ia["assignment_sha256"], ic["assignment_sha256"])

    def test_check_detects_leak(self):
        df = pd.DataFrame({"qname": ["a.x.com", "b.x.com"], "group": ["dom:x.com", "dom:x.com"],
                           "split": ["train", "val"], "label": [0, 0]})
        with self.assertRaises(S.LeakageError):
            S.check_no_leakage(df)
        df2 = pd.DataFrame({"qname": ["a.x.com", "a.x.com"], "group": ["dom:x.com", "dom:y.com"],
                            "split": ["train", "val"], "label": [0, 0]})
        with self.assertRaises(S.LeakageError):
            S.check_no_leakage(df2)

    def test_ratios_roughly_70_15_15(self):
        counts = pd.DataFrame({"a": [10] * 200, "b": [5] * 200}, index=[f"g{i}" for i in range(200)])
        m = S.assign_groups(counts, S.NEG_RATIOS, seed=1)
        share = pd.Series(m).value_counts(normalize=True)
        self.assertAlmostEqual(share["train"], 0.70, delta=0.02)
        self.assertAlmostEqual(share["val"], 0.15, delta=0.02)
        self.assertAlmostEqual(share["test"], 0.15, delta=0.02)



class TestWwwRule(unittest.TestCase):
    """DECISIONS 2026-12-20: drop benign sub=='www'; strip ONE trailing 'www' label from positives."""

    def frame(self):
        return pd.DataFrame({
            "qname": ["www.a.com", "api.www.a.com", "x1.www.t.tk", "www.y2.www.t.tk", "www.t.tk",
                      "z.sshdns.t.tk", "abc.www.www.t.tk", "x1.t.tk"],
            "registered_domain": ["a.com", "a.com", "t.tk", "t.tk", "t.tk", "t.tk", "t.tk", "t.tk"],
            "sub": ["www", "api.www", "x1.www", "www.y2.www", "www", "z.sshdns", "abc.www.www", "x1"],
            "label": [0, 0, 1, 1, 1, 1, 1, 1],
            "role": ["train_val"] * 8,
        })

    def test_transform(self):
        out, info = S.apply_www_rule(self.frame(), "drop_and_strip")
        q = dict(zip(out["qname_orig"], zip(out["qname"], out["sub"])))
        self.assertNotIn("www.a.com", q)                                    # benign bare www dropped
        self.assertEqual(q["api.www.a.com"], ("api.www.a.com", "api.www"))  # benign never stripped
        self.assertEqual(q["x1.www.t.tk"], ("x1.t.tk", "x1"))               # positive stripped
        self.assertEqual(q["www.y2.www.t.tk"], ("www.y2.t.tk", "www.y2"))   # only the trailing label
        self.assertEqual(q["abc.www.www.t.tk"], ("abc.www.t.tk", "abc.www"))  # stripped once
        self.assertEqual(q["z.sshdns.t.tk"], ("z.sshdns.t.tk", "z.sshdns"))   # no trailing www: unchanged
        self.assertNotIn("www.t.tk", q)                                     # empty after strip -> dropped
        self.assertEqual(info["benign_bare_www_dropped"], 1)
        self.assertEqual(info["positive_dot_www_stripped"], 3)
        self.assertEqual(info["positive_empty_after_strip_dropped"], 1)
        self.assertEqual(info["positive_not_ending_www_unchanged"], 2)
        self.assertTrue((out[S.WWW_MARK] == "drop_and_strip").all())
        # rebuilt qname splits back to the stripped sub (features are built from qname)
        from common.domain import split_qname
        for qq, sb in zip(out["qname"], out["sub"]):
            self.assertEqual(split_qname(qq).sub, sb)

    def test_idempotent(self):
        once, _ = S.apply_www_rule(self.frame(), "drop_and_strip")
        twice, info = S.apply_www_rule(once, "drop_and_strip")
        pd.testing.assert_frame_equal(once.reset_index(drop=True), twice.reset_index(drop=True))
        self.assertTrue(info.get("already_applied"))

    def test_dedupe_after_transform_before_split(self):
        # 'x1.www.t.tk' strips to 'x1.t.tk', which already exists -> one row is removed before splitting
        gt = self.frame()
        gt["tool_family"] = [None, None, "famA", "famA", "famA", "famB", "famB", "famA"]
        lab = pd.DataFrame({"qname": ["m.b.com"], "registered_domain": ["b.com"], "sub": ["m"], "label": [0],
                            "meta_session": ["round2"]})
        out, info = S.build_assignments(gt, lab, seed=1, www_rule="drop_and_strip")
        self.assertEqual(info["dedupe_after_www_transform_graphtunnel_rows_removed"], 1)
        self.assertFalse(out["qname"].duplicated().any())
        self.assertNotIn("www.a.com", set(out["qname_orig"]))

    def test_keep_rule_changes_nothing(self):
        out, info = S.apply_www_rule(self.frame(), "keep")
        self.assertEqual(list(out["qname"]), list(self.frame()["qname"]))


class TestPosLenFilter(unittest.TestCase):
    """DECISIONS 2026-12-21: after the www rule drop POSITIVE rows with len(sub) <= N (default 10); 0 = off."""

    def frame(self):
        subs_pos = ["r1", "creset", "paaqgxsi", "a" * 10, "a" * 11, "b" * 12, "c.d" * 4]  # len 2,6,8,10,11,12,11
        subs_neg = ["www2", "api", "a" * 10, "a" * 11]
        subs = subs_pos + subs_neg
        return pd.DataFrame({
            "qname": [f"{x}.t.tk" for x in subs_pos] + [f"{x}.ex.com" for x in subs_neg],
            "registered_domain": ["t.tk"] * len(subs_pos) + ["ex.com"] * len(subs_neg),
            "sub": subs, "label": [1] * len(subs_pos) + [0] * len(subs_neg),
            "tool_family": ["tuns", "tuns", "iodine", "famA", "famA", "famB", "famB"] + [None] * len(subs_neg),
            "role": ["train_val"] * len(subs)})

    def test_boundary_and_positives_only(self):
        f = self.frame()
        out, info = S.apply_pos_len_filter(f, 10)
        pos = out[out.label == 1]
        self.assertEqual(sorted(pos["sub"].str.len()), [11, 12, 12])    # 10 dropped, 11 kept
        self.assertNotIn("a" * 10, set(pos["sub"]))
        self.assertIn("a" * 11, set(pos["sub"]))
        self.assertEqual(info["positive_rows_dropped"], 4)
        self.assertEqual(info["dropped_by_family"], {"famA": 1, "iodine": 1, "tuns": 2})
        # benign untouched, including short ones and one of exactly 10 characters
        pd.testing.assert_frame_equal(out[out.label == 0].drop(columns=[S.POS_LEN_MARK]).reset_index(drop=True),
                                      f[f.label == 0].reset_index(drop=True))
        self.assertTrue((out[S.POS_LEN_MARK] == 10).all())

    def test_zero_is_off(self):
        f = self.frame()
        out, info = S.apply_pos_len_filter(f, 0)
        pd.testing.assert_frame_equal(out.drop(columns=[S.POS_LEN_MARK]), f)
        self.assertEqual(info["positive_rows_dropped"], 0)
        with self.assertRaises(ValueError):
            S.apply_pos_len_filter(f, -1)

    def test_idempotent(self):
        once, _ = S.apply_pos_len_filter(self.frame(), 10)
        twice, info = S.apply_pos_len_filter(once, 10)
        pd.testing.assert_frame_equal(once, twice)
        self.assertEqual(info["positive_rows_dropped"], 0)

    def test_after_www_strip_and_all_roles(self):
        # the cutoff applies to the sub AFTER the www strip: 'abcdefghi.www' (13) -> 'abcdefghi' (9) -> dropped;
        # every role (test_unknown/robustness too) is filtered; benign rows of any length stay
        gt, lab = toy()
        tv = (gt.label == 1) & (gt.role == "train_val")   # toy subs are 8 chars after the strip: lengthen them
        gt.loc[tv, "qname"] = "longpref" + gt.loc[tv, "qname"]
        gt.loc[tv, "sub"] = "longpref" + gt.loc[tv, "sub"]
        gt.loc[len(gt)] = ["abcdefghi.www.tun.tk", "tun.tk", "abcdefghi.www", 1, "test_unknown", "unk"]
        gt.loc[len(gt)] = ["abcdefghijk.www.tun.tk", "tun.tk", "abcdefghijk.www", 1, "robustness", "andx"]
        out0, _ = S.build_assignments(gt, lab, seed=7, www_rule="drop_and_strip", min_pos_sub_len=0)
        out, info = S.build_assignments(gt, lab, seed=7, www_rule="drop_and_strip", min_pos_sub_len=10)
        self.assertTrue((out.loc[out.label == 1, "sub"].str.len() > 10).all())
        self.assertNotIn("abcdefghi.tun.tk", set(out.qname))
        self.assertIn("abcdefghijk.tun.tk", set(out.qname))
        self.assertIn("abcdefghi.tun.tk", set(out0.qname))
        self.assertEqual(int((out.label == 1).sum()), int((out0.label == 1).sum()) - 3)  # 3 short positives
        self.assertEqual(sorted(out.loc[out.label == 0, "qname"]), sorted(out0.loc[out0.label == 0, "qname"]))
        self.assertEqual(info["pos_len_filter_graphtunnel"]["dropped_by_role"].get("test_unknown"), 2)
        self.assertTrue((out[S.POS_LEN_MARK] == 10).all())
        self.assertEqual(S.assignments_path("drop_and_strip", 10), S.DEFAULT_OUT_DC)
        self.assertEqual(S.assignments_path("drop_and_strip", 0), S.DEFAULT_OUT_WWW)


if __name__ == "__main__":
    unittest.main()
