"""Threshold selection on hand-made score lists (DECISIONS 2026-12-14 rules).

Run: .venv/Scripts/python -m unittest tests.test_eval_metrics -v
Rule: predict positive if score >= t; candidates are the distinct scores.
"""
import math
import unittest

from eval.metrics import at_threshold, precision_at_prevalence, select_t_high, select_t_med

# 4 positives (0.9, 0.8, 0.6, 0.3), 6 negatives (0.7, 0.5, 0.4, 0.2, 0.1, 0.05)
Y = [1, 1, 0, 1, 0, 0, 1, 0, 0, 0]
S = [0.9, 0.8, 0.7, 0.6, 0.5, 0.4, 0.3, 0.2, 0.1, 0.05]
# precision at each candidate t (ascending):
#   0.05: 4/10  0.1: 4/9  0.2: 4/8=0.5  0.3: 4/7  0.4: 3/6  0.5: 3/5
#   0.6: 3/4=0.75  0.7: 2/3  0.8: 2/2=1.0  0.9: 1/1
# FP at each t: t<=0.05:6 ... t=0.6:1 (0.7) ; t=0.8:0


class TestThresholds(unittest.TestCase):
    def test_t_med_fpr_1pct(self):
        # FPR <= 1% with 6 negatives means FP = 0 -> lowest t above 0.7 = 0.8
        self.assertEqual(select_t_med(Y, S, 0.01), 0.8)

    def test_t_med_allow_one_fp(self):
        # max FPR 1/6: FP <= 1 -> lowest t with only the 0.7 negative above = 0.6
        self.assertEqual(select_t_med(Y, S, 1 / 6), 0.6)

    def test_t_high_095(self):
        # precision >= 0.95 first reached at t = 0.8 (2/2)
        self.assertEqual(select_t_high(Y, S, 0.95), 0.8)

    def test_t_high_is_lowest_not_first_from_top(self):
        # precision >= 0.70: t=0.6 gives 0.75 (ok) even though t=0.7 gives 0.667 (not ok)
        # lower thresholds: 0.5 -> 0.6, 0.3 -> 0.571 -> so the lowest qualifying t is 0.6
        self.assertEqual(select_t_high(Y, S, 0.70), 0.6)
        # precision >= 0.5: t=0.2 gives 4/8 = 0.5; t=0.1 gives 4/9 -> 0.2
        self.assertEqual(select_t_high(Y, S, 0.5), 0.2)

    def test_ties(self):
        y, s = [1, 0, 1, 0], [0.5, 0.5, 0.9, 0.1]
        self.assertEqual(select_t_med(y, s, 0.01), 0.9)     # t=0.5 would flag the tied negative
        self.assertEqual(select_t_high(y, s, 0.6), 0.5)     # t=0.5: 2/3 = 0.667; t=0.1: 2/4
        self.assertEqual(select_t_high(y, s, 0.95), 0.9)

    def test_none_qualifies(self):
        y, s = [0, 1], [0.9, 0.1]
        self.assertTrue(math.isinf(select_t_high(y, s, 0.95)))
        self.assertTrue(math.isinf(select_t_med(y, s, 0.01)))

    def test_at_threshold(self):
        r = at_threshold(Y, S, 0.6)
        # flagged: 0.9,0.8,0.7,0.6 -> tp 3, fp 1, fn 1, tn 5
        self.assertEqual((r["tp"], r["fp"], r["fn"], r["tn"]), (3, 1, 1, 5))
        self.assertAlmostEqual(r["precision"], 0.75)
        self.assertAlmostEqual(r["recall"], 0.75)
        self.assertAlmostEqual(r["fpr"], 1 / 6)

    def test_precision_at_prevalence(self):
        # TPR 0.9, FPR 0.01, prior 1% -> 0.009 / (0.009 + 0.0099) = 0.47619...
        self.assertAlmostEqual(precision_at_prevalence(0.9, 0.01, 0.01), 0.009 / 0.0189)


if __name__ == "__main__":
    unittest.main()
