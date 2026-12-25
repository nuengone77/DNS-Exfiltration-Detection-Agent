"""V-4: what is pinned is what is loaded (S17, S18), and the event -> alert pipeline (S22). Toy model."""
import copy
import hashlib
import json
import os
import random
import tempfile
import unittest
import unittest.mock
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from common.domain import split_qname, wire_name
from common.schema import first_error, format_utc
from detection.engine import DetectionConfigError, load_detector
from detection.pipeline import Pipeline
from features.build import features_for_qname
from tests.e2e.harness import fixture_event, write_toy_model

ROOT = Path(__file__).resolve().parents[1]
T0 = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)


def event(qname, seconds=0, agent="win-vm-01", process="keep"):
    e = fixture_event("encoded_name")
    if process != "keep":
        e["process"] = process
    return {**e, "event_id": str(uuid.uuid4()), "agent_id": agent, "ts_utc": format_utc(T0 + timedelta(seconds=seconds)),
            "dns": {**e["dns"], "qname": qname}}


class DetectionCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.config = write_toy_model(self.root)

    def set(self, **changes):
        cfg = yaml.safe_load(self.config.read_text(encoding="utf-8"))
        self.config.write_text(yaml.safe_dump({**cfg, **changes}), encoding="utf-8")

    def load(self):
        return load_detector(self.config, self.root)


class TestPinning(DetectionCase):
    def refused(self, message=""):
        with unittest.mock.patch("detection.engine.joblib.load") as load:
            with self.assertRaisesRegex(DetectionConfigError, message):
                self.load()
        load.assert_not_called()  # an unverified pickle is never opened

    def test_repository_config_loads_the_frozen_model(self):
        detector = load_detector(ROOT / "configs" / "detection.yaml", ROOT)
        self.assertEqual(detector.model_id, "rf_fs1.0_20261221_dc")
        self.assertFalse(detector.window_config.high_enabled)  # decision of 2026-12-22

    def test_s18_any_manifest_change_is_refused(self):
        path = self.root / "toy" / "manifest.json"
        good = json.loads(path.read_text(encoding="utf-8"))
        names = good["feature_names"]
        for change, message in (({"feature_names": names[1:] + names[:1]}, "feature names"),
                                ({"feature_spec_version": "9"}, "spec version"), ({"model_sha256": "0" * 64}, "hash"),
                                ({"library_versions": {"scikit-learn": "0.1"}}, "scikit-learn"),
                                ({"thresholds": {"t_med": 0.1, "t_high": 0.7}}, "thresholds"), ({"model_id": "x"}, "model_id")):
            with self.subTest(change):
                path.write_text(json.dumps({**good, **change}), encoding="utf-8")
                self.refused("manifest.json differs")
                # Even if someone also updates the pinned manifest hash, the content must fit.
                self.set(manifest_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
                self.refused(message)

    def test_missing_or_malformed_files_give_a_clear_refusal(self):
        for changes in ({"windows_s": []}, {"windows_s": 600}, {"v_min": 0}, {"v_min": "800"}, {"m2_high_enabled": 1},
                        {"max_names_per_window": None}, {"t_med": None}, {"allowlist_path": "nope.txt"}, {"extra": 1},
                        {"model_dir": "nope"}):
            with self.subTest(changes):
                before = self.config.read_bytes()
                self.set(**changes)
                self.refused()
                self.config.write_bytes(before)
        self.config.write_text("a: [", encoding="utf-8")
        self.refused()

    def test_allowlist_line_that_could_never_match_is_refused(self):
        (self.root / "allow.txt").write_text("www.trusted-zone.test\n", encoding="utf-8")
        self.refused("not registered domains")

    @unittest.skipUnless(os.name == "posix", "file modes are checked on Linux only")
    def test_files_other_accounts_can_change_are_refused(self):
        (self.root / "toy" / "model.joblib").chmod(0o666)
        self.refused("chmod")


class TestPipeline(DetectionCase):
    def run_all(self, events, detector=None):
        pipeline = Pipeline(detector or self.load())
        return pipeline.apply(events, pipeline.judge(events), T0)

    def test_s22_every_alert_is_complete_and_matches_the_manifest(self):
        rng = random.Random(5)
        events = [event("".join(rng.choices("abcdefghijklmnopqrstuvwxyz234567", k=40)) + ".x.test", i) for i in range(40)]
        alerts = self.run_all(events)
        self.assertEqual({a["kind"] for a in alerts}, {"query", "window"})
        manifest = json.loads((self.root / "toy" / "manifest.json").read_text(encoding="utf-8"))
        for a in alerts:
            self.assertIsNone(first_error("alert", {**a, "alert_id": "a-000001"}))
            self.assertEqual((a["scoring"]["model_id"], a["scoring"]["model_sha256"]),
                             (manifest["model_id"], manifest["model_sha256"]))
            self.assertEqual(a["scoring"]["detection_config_sha256"], hashlib.sha256(self.config.read_bytes()).hexdigest())

    def test_window_alert_from_names_the_model_does_not_flag(self):
        # 160 names of 5 characters = 800: volume alone is enough for MEDIUM.
        names = [f"w{i:04d}.example.com" for i in range(160)]
        alerts = [a for a in self.run_all([event(n, i) for i, n in enumerate(names)])
                  if a["kind"] == "window"]
        self.assertEqual({a["window"]["window_s"] for a in alerts}, {600, 3600})
        self.assertEqual({(a["severity"], a["window"]["volume"]) for a in alerts}, {("MEDIUM", 800)})
        self.assertEqual(alerts[0]["window"]["start_utc"], "2026-12-22T12:00:00.000Z")
        self.assertEqual([a for a in self.run_all([event(n, i) for i, n in enumerate(names[:159])])
                          if a["kind"] == "window"], [])

    def test_high_is_reported_as_medium_until_enabled(self):
        # 12 long names: F and V pass together only once 10 names are flagged and 800 characters are reached.
        rng = random.Random(6)
        events = [event("".join(rng.choices("abcdefghijklmnopqrstuvwxyz234567", k=36)) + "." +
                        "".join(rng.choices("abcdefghijklmnopqrstuvwxyz234567", k=38)) + ".x.test") for _ in range(12)]
        off = [a for a in self.run_all(events) if a["kind"] == "window"]
        self.assertEqual({(a["severity"], a["window"]["level"]) for a in off}, {("MEDIUM", "HIGH")})
        self.set(m2_high_enabled=True)
        on = [a for a in self.run_all(events) if a["kind"] == "window"]
        self.assertEqual({a["severity"] for a in on}, {"HIGH"})

    def test_process_never_changes_a_verdict(self):
        name = "mfrggzdfmztwq2lk.x.test"
        evil = {**fixture_event("encoded_name")["process"], "name": "evil.exe", "image_path": "C:\\Temp\\evil.exe"}
        results = [self.run_all([event(name, process=p)])[0] for p in (None, evil)]
        for r in results:
            r.pop("source_process"), r.pop("event_id")
        self.assertEqual(*results)

    def test_allowlist_gives_info_and_keeps_the_alert(self):
        alerts = self.run_all([event("mfrggzdfmztwq2lk.trusted-zone.test"), event("mfrggzdfmztwq2lk.other.test")])
        self.assertEqual([(a["severity"], a["allowlisted"]) for a in alerts], [("INFO", True), ("HIGH", False)])

    def test_empty_sub_is_not_scored_and_extreme_years_are_handled(self):
        first = {**event("mfrggzdfmztwq2lk.x.test"), "ts_utc": "0001-01-01T00:00:00.000Z"}
        last = {**event("mfrggzdfmztwq2lk.x.test"), "ts_utc": "9999-12-31T23:59:59.999Z"}
        self.assertEqual(self.run_all([event("x.test")]), [])
        self.assertEqual(len(self.run_all([first, last])), 2)
        self.assertEqual(format_utc(datetime(1, 1, 1, tzinfo=timezone.utc)), "0001-01-01T00:00:00.000Z")

    def test_names_reach_the_model_as_their_bytes_on_the_wire(self):
        """CR-001. The expected values start from the bytes, the way ml/datasets.py read the training data."""
        for case in json.loads((ROOT / "contract/fixtures/non_ascii_names.json").read_text(encoding="utf-8")):
            sent = bytes.fromhex(case["bytes_hex"]).decode("latin-1")
            self.assertEqual((wire_name(case["qname"]), split_qname(sent).sub), (sent, case["sub"]))
            self.assertEqual((case["wire_name"], features_for_qname(sent)), (sent, case["features"]))
            detector = self.load()
            with unittest.mock.patch.object(detector, "judge", wraps=detector.judge) as judge:
                self.run_all([event(case["qname"])], detector)
            judge.assert_called_once_with([sent])
        ascii_name = "".join(map(chr, range(128)))
        self.assertEqual(wire_name(ascii_name), ascii_name)
        self.assertEqual(wire_name("\ud800"), "\xed\xa0\x80")

    def test_non_ascii_names_are_counted_in_bytes_and_shown_as_text(self):
        names = [f"ก{i:03d}.Example.com" for i in range(140)]  # 6 bytes each, but 4 characters: 840 or 560, limit 800
        alerts = self.run_all([event(n, i) for i, n in enumerate(names)])
        window = [a for a in alerts if a["kind"] == "window" and a["window"]["window_s"] == 600][0]
        self.assertGreaterEqual(window["window"]["volume"], 800)
        self.assertLess(window["window"]["volume"], 810)
        self.assertTrue(set(window["window"]["example_qnames"]) <= {n.lower() for n in names}, window["window"]["example_qnames"])
        self.assertTrue({a["qname"] for a in alerts if a["kind"] == "query"} <= set(names))

    def test_allowlist_compares_what_was_sent(self):
        # U+212A (Kelvin sign) becomes "k" when text is lowercased, but it is another name on the wire.
        detector = self.load()
        detector.allowlist = frozenset({"bank.test"})
        same, other = self.run_all([event("mfrggzdfmztwq2lk.bank.test"), event("mfrggzdfmztwq2lk.ban\u212a.test")], detector)
        self.assertEqual((same["allowlisted"], other["allowlisted"]), (True, False))

    def test_judge_changes_nothing(self):
        pipeline = Pipeline(self.load())
        events = [event(f"w{i:04d}.example.com", i) for i in range(200)]
        before = copy.deepcopy(events)
        for _ in range(3):
            verdicts = pipeline.judge(events)
        self.assertEqual(events, before)
        self.assertEqual(sum(a["kind"] == "window" for a in pipeline.apply(events, verdicts, T0)), 2)


if __name__ == "__main__":
    unittest.main()
