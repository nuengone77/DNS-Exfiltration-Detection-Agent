"""Tests for features/build.py: same path for agent events and dataset rows, forbidden inputs refused.

Run: .venv/Scripts/python -m unittest tests.test_features_build -v
"""
import ast
import unittest
from pathlib import Path

import pandas as pd

from features.build import (
    ALLOWED_INPUT_COLUMNS,
    METADATA_PREFIX,
    ForbiddenInputError,
    build_feature_frame,
    build_feature_rows,
    feature_matrix,
    features_for_qname,
)
from features.lexical import FEATURE_NAMES, lexical_features

ROOT = Path(__file__).resolve().parents[1]


class TestAgentVsDataset(unittest.TestCase):
    # Hand-written agent-style event (NOT a real agent fixture; none exists yet).
    # Only dns.qname is read; everything else in the event must never reach features.
    AGENT_EVENT = {"dns": {"qname": "  4A7F9C21B3E05D88aa10.C2.Exfil-Lab.TEST. ", "qtype": "A"},
                   "process": {"pid": 1234, "image_path": "C:\\x\\y.exe"}}
    DATASET_ROW = {"qname": "4a7f9c21b3e05d88aa10.c2.exfil-lab.test", "sub": "4a7f9c21b3e05d88aa10.c2",
                   "registered_domain": "exfil-lab.test", "label": 1, "source_host": "10.0.0.5"}

    def test_identical_features(self):
        from_agent = features_for_qname(self.AGENT_EVENT["dns"]["qname"])
        row = {k: self.DATASET_ROW[k] for k in ALLOWED_INPUT_COLUMNS}
        from_rows = dict(zip(FEATURE_NAMES, build_feature_rows([row])[0]))
        frame = build_feature_frame(pd.DataFrame([row]))
        from_frame = frame.iloc[0].to_dict()
        self.assertEqual(from_agent, from_rows)
        for name in FEATURE_NAMES:
            self.assertEqual(from_agent[name], from_frame[name], name)
        # and equal to the direct sub path
        self.assertEqual(from_agent, lexical_features(self.DATASET_ROW["sub"]))

    def test_variants_of_one_name(self):
        variants = ["WWW.Example.COM", "www.example.com.", "  www.example.com  ", "www.EXAMPLE.com."]
        ref = features_for_qname("www.example.com")
        for v in variants:
            self.assertEqual(features_for_qname(v), ref, v)
        frame = build_feature_frame(pd.DataFrame({"qname": variants}))
        for i in range(len(variants)):
            self.assertEqual(frame.iloc[i].to_dict(), ref)

    def test_bare_domain_is_empty_sub(self):
        f = features_for_qname("Example.COM.")
        self.assertTrue(all(v == 0 for v in f.values()))


class TestForbiddenInputs(unittest.TestCase):
    FORBIDDEN = ["source_host", "src_ip", "dst_ip", "qtype", "rcode", "ttl", "response_size",
                 "packet_size", "label", "registered_domain", "agent_id", "process", "image_path",
                 "ts_utc", "role", "tool_family", "anything_else"]

    def test_frame_refuses(self):
        for col in self.FORBIDDEN:
            with self.subTest(col=col):
                df = pd.DataFrame({"qname": ["a.example.com"], col: [1]})
                with self.assertRaises(ForbiddenInputError):
                    build_feature_frame(df)

    def test_rows_refuse(self):
        for col in self.FORBIDDEN:
            with self.subTest(col=col):
                with self.assertRaises(ForbiddenInputError):
                    build_feature_rows([{"qname": "a.example.com", col: 1}])

    def test_full_dm2_frame_refused(self):
        # All DM-2 columns at once: refused, the caller must select qname/sub.
        cols = ["qname", "registered_domain", "sub", "label", "role", "origin_folder", "origin_file",
                "capture", "tool_family", "source_host", "ts_utc", "has_non_ascii"]
        df = pd.DataFrame({c: ["x"] for c in cols})
        with self.assertRaises(ForbiddenInputError):
            build_feature_frame(df)

    def test_empty_input_refused(self):
        with self.assertRaises(ForbiddenInputError):
            build_feature_frame(pd.DataFrame(index=[0]))

    def test_sub_mismatch_refused(self):
        with self.assertRaises(ValueError):
            build_feature_frame(pd.DataFrame({"qname": ["a.b.example.com"], "sub": ["b"]}))

    def test_unnormalized_sub_refused(self):
        with self.assertRaises(ValueError):
            build_feature_rows([{"sub": "ABC"}])
        self.assertEqual(build_feature_rows([{"sub": "abc"}])[0], tuple(lexical_features("abc").values()))


class TestTableShape(unittest.TestCase):
    def test_columns_and_dtypes(self):
        df = pd.DataFrame({"qname": ["mfrggzdfmztwq2lk.exfil-lab.test", "example.com"]})
        out = build_feature_frame(df)
        self.assertEqual(tuple(out.columns), FEATURE_NAMES)
        self.assertEqual(str(out["sub_len"].dtype), "int64")
        self.assertEqual(str(out["sub_entropy"].dtype), "float64")
        self.assertEqual(out.loc[0, "sub_entropy"], 3.5)  # golden case 1

    def test_feature_matrix_drops_metadata(self):
        out = build_feature_frame(pd.DataFrame({"qname": ["a1.example.com"]}))
        out[METADATA_PREFIX + "label"] = 1
        out[METADATA_PREFIX + "registered_domain"] = "example.com"
        X = feature_matrix(out)
        self.assertEqual(tuple(X.columns), FEATURE_NAMES)
        with self.assertRaises(KeyError):
            feature_matrix(out.drop(columns=["sub_len"]))

    def test_no_row_wide_statistics_in_features_package(self):
        # Guard: nothing in features/ may fit/scale/normalize across rows.
        banned = {"fit", "fit_transform", "StandardScaler", "MinMaxScaler", "mean", "std", "quantile"}
        for path in (ROOT / "features").glob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            names = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
            names |= {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
            self.assertFalse(names & banned, f"{path.name}: {names & banned}")


if __name__ == "__main__":
    unittest.main()
