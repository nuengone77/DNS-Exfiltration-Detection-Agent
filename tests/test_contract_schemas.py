"""Contract fixtures against contract/schemas (contract section 12).

Run: .venv/Scripts/python -m unittest tests.test_contract_schemas -v
"""
import copy
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

from common.schema import event_reject_reason, first_error, format_utc, parse_utc

ROOT = Path(__file__).resolve().parents[1] / "contract"
API = {"alerts": "alerts", "alert_detail": "alert_detail", "alert_detail_window": "alert_detail",
       "incidents": "incidents", "summary": "summary", "agents": "agents", "model": "model",
       "error_401": "error", "login": "login_response", "audit": "audit"}


def load(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


class TestFixtures(unittest.TestCase):
    def test_schemas_are_valid(self):
        for path in (ROOT / "schemas").glob("*.json"):
            with self.subTest(path.name):
                Draft202012Validator.check_schema(load(path))

    def test_events(self):
        paths = list((ROOT / "fixtures/events").glob("*.json"))
        self.assertEqual(len(paths), 9)
        for path in paths:
            case = load(path)
            with self.subTest(path.stem):
                self.assertEqual(event_reject_reason(case["event"], "win-vm-01") or "accept", case["expect"])

    def test_batch_and_heartbeat(self):
        self.assertIsNone(first_error("batch", load("fixtures/batch.json")))
        self.assertIsNone(first_error("heartbeat", load("fixtures/heartbeat.json")))

    def test_api_fixtures(self):
        self.assertEqual({p.stem for p in (ROOT / "fixtures/api").glob("*.json")}, set(API))
        for name, definition in API.items():
            with self.subTest(name):
                self.assertIsNone(first_error(f"api#{definition}", load(f"fixtures/api/{name}.json")))


class TestStrictness(unittest.TestCase):
    def setUp(self):
        self.event = load("fixtures/events/encoded_name.json")["event"]

    def reason(self, **changes):
        return event_reject_reason({**copy.deepcopy(self.event), **changes}, "win-vm-01")

    def test_other_agent_and_odd_values(self):
        self.assertEqual(event_reject_reason(self.event, "win-vm-02"), "agent_id_mismatch")
        self.assertEqual(event_reject_reason("text", "win-vm-01"), "schema_invalid")
        self.assertEqual(self.reason(agent_id="win-vm-01\n"), "schema_invalid")
        self.assertEqual(self.reason(seq=2**63), "schema_invalid")
        self.assertEqual(self.reason(seq=True), "schema_invalid")
        self.assertEqual(self.reason(user="someone"), "schema_invalid")
        self.assertEqual(self.reason(ts_utc="2026-12-07 10:15:30.123"), "bad_timestamp")
        self.assertEqual(self.reason(dns={"qname": "\ud800.x.test", "qtype": None, "status": None}),
                         "schema_invalid")

    def test_error_text_does_not_repeat_the_value(self):
        batch = {**load("fixtures/batch.json"), "agent_version": "SECRET" * 20}
        self.assertEqual(first_error("batch", batch), "agent_version: fails 'maxLength'")

    def test_alert_kinds_do_not_mix(self):
        window, _, _, query = load("fixtures/api/alerts.json")["alerts"]
        self.assertIsNone(first_error("alert", window))
        self.assertIsNotNone(first_error("alert", {**window, "qname": "x.y.test"}))
        self.assertIsNotNone(first_error("alert", {**window, "window": None}))
        self.assertIsNotNone(first_error("alert", {**query, "qname": None}))
        self.assertIsNotNone(first_error("alert", {**query, "window": window["window"]}))

    def test_time_round_trip(self):
        self.assertEqual(format_utc(parse_utc("2026-12-07T10:15:30.007Z")), "2026-12-07T10:15:30.007Z")


if __name__ == "__main__":
    unittest.main()
