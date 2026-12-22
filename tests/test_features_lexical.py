"""Tests for features/lexical.py (contract 7.1 step 4, 7.2, 7.3).

Run: .venv/Scripts/python -m unittest tests.test_features_lexical -v
"""
import json
import math
import unittest
from pathlib import Path

from common.domain import split_qname
from features.lexical import FEATURE_NAMES, FEATURE_SPEC_VERSION, lexical_features, lexical_vector, shannon_entropy

GOLDEN = Path(__file__).resolve().parents[1] / "contract" / "fixtures" / "feature_golden.json"
TOL = 5e-5  # contract 7.3: compare to 4 decimals


class TestSpec(unittest.TestCase):
    def test_version(self):
        self.assertEqual(FEATURE_SPEC_VERSION, "1.0")

    def test_names_and_order_fixed(self):
        # Contract 7.2 table, rows 1..16, in this exact order.
        self.assertEqual(FEATURE_NAMES, (
            "sub_len", "sub_num_labels", "max_label_len", "mean_label_len", "sub_entropy",
            "digit_ratio", "alpha_ratio", "other_ratio", "hex_ratio", "vowel_ratio",
            "longest_digit_run", "longest_consonant_run", "unique_char_ratio",
            "charset_hex", "charset_base32", "charset_b64url",
        ))
        self.assertIsInstance(FEATURE_NAMES, tuple)  # immutable
        self.assertEqual(list(lexical_features("abc").keys()), list(FEATURE_NAMES))
        self.assertEqual(len(lexical_vector("abc")), 16)


class TestGolden(unittest.TestCase):
    def test_every_golden_case(self):
        cases = json.loads(GOLDEN.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(cases), 4)
        for case in cases:
            with self.subTest(qname=case["qname"]):
                s = split_qname(case["qname"])
                self.assertEqual(s.registered_domain, case["registered_domain"])
                self.assertEqual(s.sub, case["sub"])
                got = lexical_features(s.sub)
                self.assertEqual(set(got), set(case["features"]))
                for name, want in case["features"].items():
                    self.assertLessEqual(abs(got[name] - want), TOL, f"{name}: got {got[name]} want {want}")


class TestHandComputed(unittest.TestCase):
    def test_entropy(self):
        # "aaaa": one symbol, p=1 -> -(1*log2 1) = -0.0 -> must be +0.0
        h = shannon_entropy("aaaa")
        self.assertEqual(h, 0.0)
        self.assertEqual(math.copysign(1.0, h), 1.0)  # not -0.0
        self.assertEqual(math.copysign(1.0, lexical_features("aaaa")["sub_entropy"]), 1.0)
        # "abcd": 4 symbols, p=1/4 each -> 4 * (1/4 * 2) = 2.0
        self.assertEqual(shannon_entropy("abcd"), 2.0)
        self.assertEqual(lexical_features("abcd")["sub_entropy"], 2.0)
        # dots are not characters (7.1 step 4): "ab.cd" has the same entropy as "abcd"
        self.assertEqual(lexical_features("ab.cd")["sub_entropy"], 2.0)

    def test_digit_ratio(self):
        f = lexical_features("a1b2")
        self.assertEqual(f["digit_ratio"], 0.5)   # 2 digits / 4
        self.assertEqual(f["alpha_ratio"], 0.5)   # 2 letters / 4
        self.assertEqual(f["other_ratio"], 0.0)
        self.assertEqual(f["vowel_ratio"], 0.5)   # a / (a, b)
        self.assertEqual(f["hex_ratio"], 1.0)     # a,1,b,2 all hex
        self.assertEqual(f["longest_digit_run"], 1)
        self.assertEqual(f["longest_consonant_run"], 1)  # b

    def test_labels(self):
        # "a.bc.def": 3 labels of length 1, 2, 3; sub_len counts dots = 8; n = 6
        f = lexical_features("a.bc.def")
        self.assertEqual(f["sub_len"], 8)
        self.assertEqual(f["sub_num_labels"], 3)
        self.assertEqual(f["max_label_len"], 3)
        self.assertEqual(f["mean_label_len"], 2.0)   # 6 / 3
        self.assertEqual(f["unique_char_ratio"], 1.0)  # a b c d e f all distinct

    def test_other_chars(self):
        # "a-b_9": n=5, digits 1 (9), letters 2 (a,b), other 2 (-,_)
        f = lexical_features("a-b_9")
        self.assertAlmostEqual(f["digit_ratio"], 0.2)
        self.assertAlmostEqual(f["alpha_ratio"], 0.4)
        self.assertAlmostEqual(f["other_ratio"], 0.4)
        self.assertEqual(f["charset_b64url"], 1)
        self.assertEqual(f["charset_base32"], 0)  # '-', '_', '9' not in a-z2-7
        self.assertEqual(f["charset_hex"], 0)

    def test_runs_skip_dots(self):
        # "12.34": dots skipped -> "1234" -> digit run 4 (contract 7.2 #11 "ข้ามจุด")
        self.assertEqual(lexical_features("12.34")["longest_digit_run"], 4)
        # consonants: "bc.df" -> "bcdf" run 4; a digit breaks the run: "bc1df" -> 2
        self.assertEqual(lexical_features("bc.df")["longest_consonant_run"], 4)
        self.assertEqual(lexical_features("bc1df")["longest_consonant_run"], 2)
        # 'y' is a consonant (not in aeiou)
        self.assertEqual(lexical_features("xyz")["longest_consonant_run"], 3)

    def test_charsets(self):
        self.assertEqual(lexical_features("mzxw6ytb")["charset_base32"], 1)  # a-z, 6
        self.assertEqual(lexical_features("mzxw8ytb")["charset_base32"], 0)  # 8 not base32
        self.assertEqual(lexical_features("deadbeef")["charset_hex"], 1)
        self.assertEqual(lexical_features("deadbeeg")["charset_hex"], 0)

    def test_no_letters(self):
        f = lexical_features("123")
        self.assertEqual(f["vowel_ratio"], 0.0)  # no letters -> 0
        self.assertEqual(f["longest_consonant_run"], 0)
        self.assertEqual(f["longest_digit_run"], 3)

    def test_empty_sub(self):
        # Contract 7.1 step 4: n = 0 -> every feature is 0
        for sub in ("",):
            f = lexical_features(sub)
            self.assertTrue(all(v == 0 for v in f.values()), f)
            self.assertEqual(math.copysign(1.0, f["sub_entropy"]), 1.0)

    def test_non_ascii_is_other(self):
        # CR-001 pending: non-ASCII chars count as "other", never as digit/letter.
        # "a²" (superscript two): str.isdigit() would say True; spec says 0-9 only.
        f = lexical_features("a²")
        self.assertEqual(f["digit_ratio"], 0.0)
        self.assertEqual(f["alpha_ratio"], 0.5)
        self.assertEqual(f["other_ratio"], 0.5)
        self.assertEqual(f["charset_b64url"], 0)
        f = lexical_features("été")  # "été": é is not an ASCII vowel/letter
        self.assertAlmostEqual(f["alpha_ratio"], 1 / 3)
        self.assertEqual(f["vowel_ratio"], 0.0)

    def test_pure_and_deterministic(self):
        a = lexical_vector("4a7f9c21b3e05d88aa10.c2")
        b = lexical_vector("4a7f9c21b3e05d88aa10.c2")
        self.assertEqual(a, b)


if __name__ == "__main__":
    unittest.main()
