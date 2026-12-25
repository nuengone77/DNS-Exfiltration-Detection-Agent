"""V-7: what the audit log holds, and what it must never hold (S16, contract section 10). Toy model.

Run: .venv/Scripts/python -m unittest tests.e2e.test_audit -v
"""
import json
import sqlite3
import unittest
from contextlib import closing
from datetime import timedelta

import yaml

from common.schema import format_utc
from detection.engine import load_detector
from server.refusals import MAX_KEYS, RefusalCounter
from tests.e2e.harness import ZERO, FakeAgent, fixture_event
from tests.e2e.test_dashboard_api import CODED, JSON, PASSWORD, T0, DashboardCase


class TestAudit(DashboardCase):
    def refused(self, action):
        self.app.state.write_refusals()
        return self.audit(action)

    def test_batches_and_their_results(self):
        body = self.agent.body([fixture_event("encoded_name"), fixture_event("normal"), {"x": 1}], sent=self.clock)
        self.send(body)
        self.send(body)
        self.send(self.agent.body([fixture_event("normal")], sent=self.clock))
        ok = [(who, d) for who, _, d in self.audit("batch_accepted")]
        self.assertEqual(ok, [
            ("agent:win-vm-01", {"batch_seq": 1, "accepted": 2, "duplicate_events": 0,
                                 "rejected": {"unknown_schema_version": 1}}),
            ("agent:win-vm-01", {"batch_seq": 2, "accepted": 0, "duplicate_events": 1, "rejected": {}})])
        self.assertEqual(self.audit("batch_duplicate"), [("agent:win-vm-01", "batch_duplicate", {"batch_seq": 1})])

    def test_refusals_of_a_proven_agent_are_written_one_by_one(self):
        event = fixture_event("normal")
        self.send(self.agent.body([event], sent=self.clock))
        self.send(self.agent.body([fixture_event("encoded_name")], seq=1, sent=self.clock))
        self.send(self.agent.body([event], seq=7, sent=self.clock - timedelta(hours=1)))
        self.send(self.agent.body([event], seq=8, sent=self.clock), agent=self.other)
        for junk in (b"not json", b"[]", b"[" * 100_000):
            self.send(junk)
        self.beat(self.agent.heartbeat(sent=self.clock - timedelta(hours=1)))
        rows = [(who, d["reason"], d.get("batch_seq")) for who, _, d in self.audit("batch_refused")]
        self.assertEqual(rows, [("agent:win-vm-01", "batch_seq_conflict", 1), ("agent:win-vm-01", "stale_timestamp", 7),
                                ("agent:win-vm-02", "agent_id_mismatch", 8), ("agent:win-vm-01", "invalid_json", None),
                                ("agent:win-vm-01", "schema_invalid", None), ("agent:win-vm-01", "invalid_json", None)])
        self.assertEqual(len(self.audit("heartbeat_refused")), 1)

    def test_unproven_refusals_are_counted_not_listed(self):
        body = self.agent.body([fixture_event("normal")], sent=self.clock)
        before = self.rows("SELECT COUNT(*) FROM audit_log")
        for _ in range(30):
            self.send(body, Authorization="Bearer wrong")
        self.clock += timedelta(seconds=5)
        status, reply = self.send(body, **{"X-Signature": "sha256=" + ZERO})
        self.assertEqual((status, reply["error"]["code"]), (401, "unauthorized"))  # does not say which part was wrong
        self.assertEqual(self.rows("SELECT COUNT(*) FROM audit_log"), before)  # a flood causes no writes
        rows = {d["reason"]: d for _, _, d in self.refused("batch_refused")}
        self.assertEqual(rows["unauthorized"], {"agent_id": None, "client": "127.0.0.1", "reason": "unauthorized",
                                                "count": 30, "first_utc": format_utc(T0), "last_utc": format_utc(T0)})
        self.assertEqual((rows["bad_signature"]["agent_id"], rows["bad_signature"]["count"]), ("win-vm-01", 1))
        self.assertEqual(len(self.refused("batch_refused")), 2)  # not written twice

    def test_rate_limit_large_body_and_login_flood(self):
        self.stop_all()
        self.start(burst=1, requests_per_s=0.001, max_body_bytes=1000)
        self.send(b"x" * 2000)
        self.send(b"x")
        for _ in range(7):
            self.post("/auth/login", {"username": "nobody", "password": "x"}, {})
        self.assertEqual([d["reason"] for _, _, d in self.refused("batch_refused")], ["body_too_large", "rate_limited"])
        self.assertEqual([d["count"] for _, _, d in self.refused("login_refused")], [2])

    def test_waiting_counts_are_written_when_the_server_stops(self):
        self.send(b"x", Authorization="")
        self.stop_all()
        self.assertEqual(len(self.audit("batch_refused")), 1)
        self.assertEqual(self.rows("SELECT action FROM audit_log ORDER BY id DESC LIMIT 1"), [("server_stopped",)])

    def test_s16_changed_settings_are_noticed(self):
        settings = {"port": 8000, "replay_window_s": 300}
        def restart(**options):
            self.stop_all()
            self.start(settings=settings, **options)
            return [d for _, _, d in self.audit("config_changed")][-1:]
        restart()  # the first start of this test had no settings
        count = len(self.audit("config_changed"))
        restart()
        self.assertEqual(len(self.audit("config_changed")), count)  # nothing changed, nothing written
        settings["replay_window_s"] = 600
        with self.assertLogs("server", "WARNING") as logs:
            self.assertEqual(restart(), [{"replay_window_s": {"from": 300, "to": 600}}])
        self.assertIn("replay_window_s", "".join(logs.output))

        (self.root / "allow2.txt").write_text("other-zone.test\n", encoding="utf-8")
        cfg = yaml.safe_load(self.config.read_text(encoding="utf-8"))
        changed = self.root / "changed.yaml"
        changed.write_text(yaml.safe_dump({**cfg, "allowlist_path": "allow2.txt"}), encoding="utf-8")
        detector = load_detector(changed, self.root)
        self.assertEqual(set(restart(detector=detector)[0]), {"allowlist_sha256", "detection_config_sha256"})

        old = self.agent
        self.agent = FakeAgent("win-vm-01")  # new token and key
        change = restart(detector=detector)[0]
        self.assertEqual(set(change), {"agents"})
        self.assertNotEqual(change["agents"]["from"]["win-vm-01"], change["agents"]["to"]["win-vm-01"])
        self.assertEqual(change["agents"]["from"]["win-vm-02"], change["agents"]["to"]["win-vm-02"])
        for secret in (old.token, old.key.hex(), old.credential.token_sha256):
            self.assertNotIn(secret, str(self.rows("SELECT * FROM audit_log")))

    def test_a_refused_model_is_written(self):
        self.stop_all()
        with self.assertLogs("server.scoring"):
            self.start(detector=None, not_started="model.joblib differs from the pinned hash")
        self.assertIn("pinned hash", self.audit("scoring_unavailable")[0][2]["reason"])
        self.assertEqual(self.audit("config_changed")[-1][2]["model_id"], {"from": "toy", "to": None})

    def test_no_secret_or_body_reaches_the_log(self):
        self.send_names(CODED + ".x.test")
        body = self.agent.body([fixture_event("encoded_name")], sent=self.clock)
        self.send(body, Authorization="Bearer " + self.agent.token + "x")
        self.send(body.replace(b"exfil-lab", b"other-lab-"))
        self.call("POST", "/auth/login", json.dumps({"username": PASSWORD, "password": PASSWORD}), JSON)
        self.app.state.write_refusals()
        text = str(self.rows("SELECT * FROM audit_log"))
        for secret in (self.agent.token, self.agent.key.hex(), PASSWORD, CODED, "exfil-lab", "helper.exe"):
            self.assertNotIn(secret, text)

    def test_batch_is_not_saved_if_it_cannot_be_audited(self):
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("CREATE TRIGGER full BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'full'); END")
        body = self.agent.body([fixture_event("normal")], sent=self.clock)
        with self.assertLogs("server", "ERROR"):
            self.assertEqual(self.send(body)[0], 503)
        self.assertEqual(self.rows("SELECT COUNT(*) FROM events"), [(0,)])
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("DROP TRIGGER full")
        self.assertEqual(self.send(body)[1]["status"], "accepted")


class TestRefusalCounter(unittest.TestCase):
    def test_many_addresses_cannot_grow_it(self):
        counter = RefusalCounter()
        for i in range(5000):
            counter.add("batch_refused", None, f"10.0.{i // 256}.{i % 256}", "unauthorized", "t")
        rows = counter.take()
        self.assertEqual(len(rows), MAX_KEYS + 1)
        self.assertEqual(sum(d["count"] for _, d in rows), 5000)
        self.assertEqual(counter.take(), [])


if __name__ == "__main__":
    unittest.main()
