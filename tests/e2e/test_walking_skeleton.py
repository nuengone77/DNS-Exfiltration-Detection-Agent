"""P0 walking skeleton: fake agent -> signed batch -> server -> alert -> GET /api/v1/alerts.

Real HTTP on 127.0.0.1 with a random port. The model is a TOY trained here on made-up
names: these tests show that the parts connect, and say nothing about detection quality.

Run: .venv/Scripts/python -m unittest tests.e2e.test_walking_skeleton -v
"""
import hashlib
import json
import tempfile
import unittest
import unittest.mock
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from common.schema import first_error
from detection.engine import DetectionConfigError, load_detector
from tests.e2e.harness import FIXTURES, ZERO, ServerCase, fixture_event, write_toy_model


class TestWalkingSkeleton(ServerCase):
    def test_signed_batch_becomes_an_alert(self):
        bad = fixture_event("encoded_name")
        status, reply = self.send(self.agent.body([fixture_event("normal"), bad, fixture_event("pf_drop")]))
        self.assertEqual((status, first_error("api#events_response", reply)), (200, None))
        self.assertEqual((reply["status"], reply["accepted"], reply["rejected"]), ("accepted", 3, []))
        (alert,) = self.alerts()["alerts"]
        self.assertEqual((alert["event_id"], alert["qname"], alert["severity"]),
                         (bad["event_id"], bad["dns"]["qname"], "HIGH"))
        self.assertEqual(alert["source_process"]["name"], "helper.exe")
        self.assertEqual(alert["scoring"]["detection_config_sha256"],
                         hashlib.sha256(self.config.read_bytes()).hexdigest())
        self.assertEqual(self.rows("SELECT COUNT(*), SUM(scored = 1) FROM events"), [(3, 3)])

    def test_bad_events_do_not_refuse_the_batch(self):
        cases = [json.loads(p.read_text(encoding="utf-8")) for p in sorted((FIXTURES / "events").glob("*.json"))]
        _, reply = self.send(self.agent.body([c["event"] for c in cases]))
        self.assertEqual([r["reason"] for r in reply["rejected"]],
                         [c["expect"] for c in cases if c["expect"] != "accept"])
        self.assertEqual(reply["accepted"], sum(c["expect"] == "accept" for c in cases))

    def test_allowlist_unknown_process_and_filters(self):
        a, b = fixture_event("encoded_name"), fixture_event("process_null")
        a["dns"]["qname"] = "mfrggzdfmztwq2lk.trusted-zone.test"
        b["dns"]["qname"] = "mfrggzdfmztwq2lk.' OR 1=1 --<script>.test"
        self.send(self.agent.body([a, b]))
        newest, oldest = self.alerts()["alerts"]
        self.assertEqual((oldest["severity"], oldest["allowlisted"]), ("INFO", True))
        self.assertIsNone(newest["source_process"])
        self.assertEqual(newest["qname"], b["dns"]["qname"])  # kept as plain text
        self.assertEqual(self.alerts("?severity=INFO")["alerts"], [oldest])
        self.assertEqual(self.alerts("?agent_id=x'%20OR%201=1--")["alerts"], [])
        page = self.alerts("?limit=1")
        self.assertEqual(page["alerts"], [newest])
        last = self.alerts("?limit=1&cursor=" + page["next_cursor"])
        self.assertEqual((last["alerts"], last["next_cursor"]), ([oldest], None))
        self.assertEqual(self.call("GET", "/api/v1/alerts?limit=0")[0], 400)

    def test_authentication(self):
        body = self.agent.body([fixture_event("encoded_name")])
        self.assertEqual(self.send(body, Authorization="Bearer wrong")[0], 401)
        self.assertEqual(self.send(body, Authorization="")[0], 401)
        self.assertEqual(self.send(body, **{"X-Signature": "sha256=" + ZERO})[0], 401)
        changed = body.replace(b"exfil-lab", b"other-lab")
        self.assertEqual(self.call("POST", "/v1/events", changed, self.agent.headers(body))[0], 401)
        # win-vm-02 signs correctly but claims to be win-vm-01.
        self.assertEqual(self.send(body, agent=self.other)[0], 403)
        self.assertEqual(self.rows("SELECT COUNT(*) FROM events"), [(0,)])

    def test_resend_replay_and_order(self):
        event = fixture_event("encoded_name")
        body = self.agent.body([event])
        self.assertEqual(self.send(body)[1]["status"], "accepted")
        status, again = self.send(body)
        self.assertEqual((status, again["status"], again["accepted"]), (200, "duplicate", 0))
        self.assertEqual(self.send(self.agent.body([fixture_event("normal")], seq=1))[0], 409)
        _, repeat = self.send(self.agent.body([event], seq=5))  # known event in a new batch
        self.assertEqual((repeat["accepted"], repeat["duplicate_events"]), (0, 1))
        self.assertEqual(self.send(self.agent.body([event], seq=4))[0], 409)
        old = datetime.now(timezone.utc) - timedelta(seconds=301)
        status, reply = self.send(self.agent.body([event], seq=6, sent=old))
        self.assertEqual((status, reply["error"]["code"]), (400, "stale_timestamp"))
        self.assertEqual(len(self.alerts()["alerts"]), 1)

    def test_batch_that_waited_too_long_is_resigned(self):  # CR-004
        event, now = fixture_event("encoded_name"), datetime.now(timezone.utc)
        status, reply = self.send(self.agent.body([event], seq=1, sent=now - timedelta(hours=1)))
        self.assertEqual((status, reply["error"]["code"]), (400, "stale_timestamp"))
        self.assertEqual(self.rows("SELECT (SELECT COUNT(*) FROM batches), (SELECT COUNT(*) FROM events)"), [(0, 0)])
        _, reply = self.send(self.agent.body([event], seq=1, sent=now))
        self.assertEqual((reply["status"], reply["accepted"]), ("accepted", 1))
        # The reply was lost, so the agent signs the same events once more.
        _, reply = self.send(self.agent.body([event], seq=1, sent=now + timedelta(seconds=1)))
        self.assertEqual((reply["status"], reply["accepted"]), ("duplicate", 0))
        changed = {**event, "seq": event["seq"] + 1}
        self.assertEqual(self.send(self.agent.body([changed], seq=1))[0], 409)
        self.assertEqual(len(self.alerts()["alerts"]), 1)

    def test_same_event_id_from_two_agents(self):
        event = fixture_event("encoded_name")
        self.send(self.agent.body([event]))
        _, reply = self.send(self.other.body([{**event, "agent_id": "win-vm-02"}]), agent=self.other)
        self.assertEqual(reply["accepted"], 1)

    def test_malformed_bodies(self):
        nested = b"[" * 100_000
        for body in (b"", b"not json", b"[]", b"\xff", nested, self.agent.body([]),
                     self.agent.body([fixture_event("normal")], extra=1)):
            with self.subTest(body[:20]):
                self.assertEqual(self.send(body)[0], 400)

    def test_large_body(self):
        self.start(max_body_bytes=1000)
        self.assertEqual(self.send(b"x" * 1001)[0], 413)
        self.assertEqual(self.call("GET", "/v1/health"), (200, {"status": "ok"}))

    def test_dashboard_refuses_by_default(self):
        self.assertEqual(self.call("GET", "/api/v1/alerts", headers={})[0], 401)
        self.assertEqual(self.call("GET", "/docs")[0], 404)


class TestModelPinning(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.config = write_toy_model(self.root)

    def test_one_changed_byte_stops_detection_before_loading(self):
        path = self.root / "toy" / "model.joblib"
        data = bytearray(path.read_bytes())
        data[-1] ^= 1
        path.write_bytes(data)
        with unittest.mock.patch("detection.engine.joblib.load") as load:
            with self.assertRaisesRegex(DetectionConfigError, "pinned hash"):
                load_detector(self.config, self.root)
        load.assert_not_called()

    def test_changed_threshold_stops_detection(self):
        cfg = yaml.safe_load(self.config.read_text(encoding="utf-8"))
        self.config.write_text(yaml.safe_dump({**cfg, "t_med": 0.9, "t_high": 0.95}), encoding="utf-8")
        with self.assertRaisesRegex(DetectionConfigError, "thresholds"):
            load_detector(self.config, self.root)


if __name__ == "__main__":
    unittest.main()
