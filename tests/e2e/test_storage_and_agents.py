"""V-2 (database) and V-3 (heartbeat, silent agents, sequence gaps, clock difference).

S4 = no duplicate rows, S10 = a silent agent is noticed, S11 = hostile text stays plain text.
Run: .venv/Scripts/python -m unittest tests.e2e.test_storage_and_agents -v
"""
import json
import logging
import sqlite3
import time
import unittest
import uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone

from common.schema import first_error, format_utc
from server.store import Store, StoreError
from tests.e2e.harness import ServerCase, fixture_event

T0 = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)


def event(seq, name="normal", **dns):
    e = fixture_event(name)
    return {**e, "event_id": str(uuid.uuid4()), "seq": seq, "dns": {**e["dns"], **dns}}


class ClockCase(ServerCase):
    """The server's clock only moves when the test moves it."""

    def setUp(self):
        self.clock = T0
        super().setUp()

    def start(self, **options):
        super().start(**{"now": lambda: self.clock, "agent_silent_after_s": 120, **options})

    def wait(self, seconds):
        self.clock += timedelta(seconds=seconds)

    def send_events(self, *events, agent=None):
        agent = agent or self.agent
        status, reply = self.send(agent.body([{**e, "agent_id": agent.agent_id} for e in events],
                                             sent=self.clock), agent=agent)
        self.assertEqual(status, 200)
        return reply

    def heartbeat(self, agent=None, **changes):
        agent = agent or self.agent
        status, reply = self.beat(agent.heartbeat(**{"sent": self.clock, **changes}), agent=agent)
        if status == 200:
            self.assertIsNone(first_error("api#heartbeat_response", reply))
        return status, reply

    def agents(self):
        status, data = self.call("GET", "/api/v1/agents")
        self.assertEqual((status, first_error("api#agents", data)), (200, None))
        return {a["agent_id"]: a for a in data["agents"]}

    def audit(self):
        """Only what concerns the agents' state. test_audit checks the other rows."""
        skip = ("server_started", "server_stopped", "detection_started", "account_added", "login", "batch_accepted",
                "batch_duplicate", "batch_refused", "heartbeat_refused")
        return [(action, json.loads(detail)) for action, detail in
                self.rows("SELECT action, detail FROM audit_log ORDER BY id") if action not in skip]


class TestStorage(ClockCase):
    def test_s11_hostile_text_is_stored_and_returned_unchanged(self):
        names = ["mfrggzdfmztwq2lk'); DROP TABLE events;--.x.test", "mfrggzdfmztwq2lk<img src=x onerror=alert(1)>.x.test",
                 "mfrggzdfmztwq2lk\u202e\x00\n%s{0}.x.test"]
        events = [event(i, "encoded_name", qname=n) for i, n in enumerate(names, 1)]
        for e in events:
            e["process"] = {**e["process"], "name": "a'; DELETE FROM alerts;--"}
        reply = self.send_events(*events)
        self.assertEqual(reply["accepted"], 3)
        self.assertEqual([json.loads(b)["dns"]["qname"] for (b,) in self.rows("SELECT body FROM events ORDER BY seq")],
                         names)
        shown = self.alerts()["alerts"]
        self.assertEqual({a["qname"] for a in shown}, set(names))
        self.assertEqual({a["source_process"]["name"] for a in shown}, {"a'; DELETE FROM alerts;--"})

    def test_s4_no_duplicate_rows_and_registered_domain(self):
        body = self.agent.body([event(1, qname="A.B.Example.CO.UK."), event(2)], sent=self.clock)
        for _ in range(2):
            self.send(body)
        self.assertEqual(self.rows("SELECT (SELECT COUNT(*) FROM events), (SELECT COUNT(*) FROM batches)"), [(2, 1)])
        self.assertEqual(self.rows("SELECT registered_domain FROM events WHERE seq = 1"), [("example.co.uk",)])
        self.assertEqual(self.rows("SELECT received_utc, ts_sent_utc FROM batches"), [(format_utc(T0),) * 2])

    def test_audit_log_is_append_only(self):
        self.send_events(event(1), event(5))
        self.assertEqual(len(self.audit()), 1)
        with closing(sqlite3.connect(self.db)) as db:
            for sql in ("DELETE FROM audit_log", "UPDATE audit_log SET actor = 'x'"):
                with self.subTest(sql), self.assertRaisesRegex(sqlite3.Error, "append-only"):
                    db.execute(sql)
        self.assertEqual(len(self.audit()), 1)

    def test_other_or_broken_database_is_refused_and_not_changed(self):
        old = self.root / "old.db"
        with closing(sqlite3.connect(old)) as db, db:
            db.execute("CREATE TABLE events (x)")
        broken = self.root / "broken.db"
        broken.write_bytes(b"not a database, not a database, " * 40)
        for path in (old, broken):
            before = path.read_bytes()
            with self.subTest(path.name), self.assertRaises(StoreError):
                Store(path, ["win-vm-01"], format_utc(T0))
            self.assertEqual(path.read_bytes(), before)


class TestAgents(ClockCase):
    def test_heartbeat_is_shown(self):
        self.assertEqual(self.agents()["win-vm-01"], {
            "agent_id": "win-vm-01", "silent": True, "last_heartbeat_utc": None, "agent_version": None,
            "forward_mode": None, "spool_bytes": None, "events_dropped": None, "gap_events": None,
            "prefilter_dropped": None})
        status, reply = self.heartbeat(spool_bytes=7, events_dropped=3, forward_mode="prefilter")
        self.assertEqual((status, reply), (200, {"status": "accepted", "server_time_utc": format_utc(T0)}))
        shown = self.agents()
        self.assertEqual((shown["win-vm-01"]["silent"], shown["win-vm-01"]["last_heartbeat_utc"],
                          shown["win-vm-01"]["spool_bytes"], shown["win-vm-01"]["events_dropped"]),
                         (False, format_utc(T0), 7, 3))
        self.assertTrue(shown["win-vm-02"]["silent"])

    def test_heartbeat_is_checked_like_a_batch(self):
        body = self.agent.heartbeat(sent=self.clock)
        self.assertEqual(self.beat(body, Authorization="Bearer x")[0], 401)
        self.assertEqual(self.call("POST", "/v1/heartbeat", body + b" ", self.agent.headers(body))[0], 401)
        self.assertEqual(self.beat(body, agent=self.other)[0], 403)
        for changes in ({"spool_bytes": -1}, {"extra": 1}, {"cpu_pct": float("nan")}, {"rss_mb": float("inf")},
                        {"agent_version": "\ud800"}, {"ts_utc": "2026-02-31T00:00:00.000Z"}):
            with self.subTest(changes):
                self.assertEqual(self.heartbeat(**changes)[0], 400)
        self.assertEqual(self.rows("SELECT COUNT(*) FROM heartbeats"), [(0,)])

    def test_s10_silent_agent_is_noted_once_and_its_return_too(self):
        self.heartbeat()
        self.heartbeat(self.other)
        self.wait(120)
        self.heartbeat(self.other)
        self.assertFalse(self.agents()["win-vm-01"]["silent"])  # exactly at the limit
        self.wait(1)
        self.assertTrue(self.agents()["win-vm-01"]["silent"])
        with self.assertLogs("server", logging.WARNING) as logs:
            for _ in range(3):
                self.app.state.note_silent_agents()
        self.assertEqual(len(logs.output), 1)
        silent = ("agent_silent", {"agent_id": "win-vm-01", "last_heartbeat_utc": format_utc(T0)})
        self.assertEqual(self.audit(), [silent])
        self.heartbeat()
        self.assertFalse(self.agents()["win-vm-01"]["silent"])
        self.assertEqual(self.audit(), [silent, ("agent_back", {"agent_id": "win-vm-01"})])

    def test_events_do_not_count_as_a_heartbeat(self):
        self.heartbeat()
        self.wait(121)
        self.send_events(event(1))
        self.assertTrue(self.agents()["win-vm-01"]["silent"])

    def test_replayed_heartbeat_does_not_hide_a_silent_agent(self):
        captured = self.agent.heartbeat(sent=self.clock)
        self.beat(captured)
        self.wait(121)  # still inside the 300 s replay window
        self.assertEqual(self.beat(captured)[1]["status"], "duplicate")
        self.assertEqual(self.heartbeat(sent=self.clock - timedelta(seconds=122))[1]["status"], "duplicate")
        self.assertTrue(self.agents()["win-vm-01"]["silent"])

    def test_restart_gives_agents_time_to_report(self):
        self.heartbeat()
        self.wait(3600)  # the server was off
        self.start()
        self.app.state.note_silent_agents()
        self.assertEqual(self.audit(), [])
        self.wait(121)
        with self.assertLogs("server", logging.WARNING):
            self.app.state.note_silent_agents()
        self.assertEqual([d["agent_id"] for _, d in self.audit()], ["win-vm-01", "win-vm-02"])
        self.start()  # a second restart does not report the same silence again
        self.wait(121)
        self.app.state.note_silent_agents()
        self.assertEqual(len(self.audit()), 2)

    def test_silence_is_noticed_without_any_request(self):
        with self.assertLogs("server", logging.WARNING):
            self.start(now=lambda: datetime.now(timezone.utc), agent_silent_after_s=1)
            deadline = time.monotonic() + 10
            while len(self.audit()) < 2 and time.monotonic() < deadline:
                time.sleep(0.1)
        self.assertEqual([a for a, _ in self.audit()], ["agent_silent"] * 2)

    def test_batches_do_not_use_up_the_heartbeat_allowance(self):
        self.start(requests_per_s=0.01, burst=1)
        self.send_events(event(1))
        self.assertEqual(self.send(self.agent.body([event(2)], sent=self.clock))[0], 429)
        self.assertEqual(self.heartbeat()[0], 200)

    def test_sequence_gaps(self):
        def gap():
            return self.agents()["win-vm-01"]["gap_events"]
        self.send_events(event(10), event(11))  # numbers before the first one seen are not a gap
        self.assertIsNone(gap())
        self.heartbeat()
        self.assertEqual(gap(), 0)
        self.send_events(event(15), event(13))  # 12 and 14 are missing
        self.assertEqual(gap(), 2)
        self.send_events(event(16), {**event(17), "schema_version": "9"}, event(18))  # refused is not missing
        self.assertEqual(gap(), 2)
        self.send_events(event(12))  # arrives late
        self.assertEqual(gap(), 1)
        self.send_events(event(100), agent=self.other)
        self.assertEqual(gap(), 1)
        self.assertEqual(self.audit(), [("seq_gap", {"agent_id": "win-vm-01", "batch_seq": 2, "missing": 2})])
        self.wait(1)
        self.heartbeat(gap_events=5)  # the agent knows of more
        self.assertEqual(gap(), 5)

    def test_reused_sequence_number_is_noted(self):
        first = event(1)
        self.send_events(first)
        self.send_events(first, event(2))  # the same event again is normal
        self.assertEqual(self.audit(), [])
        self.send_events(event(1))  # another event with a number already used
        self.assertEqual(self.audit(), [("seq_reused", {"agent_id": "win-vm-01", "batch_seq": 3, "events": 1})])

    def test_clock_difference_is_recorded(self):
        with self.assertNoLogs("server", logging.WARNING):
            self.heartbeat(sent=T0 - timedelta(seconds=5))
        with self.assertLogs("server", logging.WARNING) as logs:
            self.heartbeat(sent=T0 + timedelta(seconds=42, milliseconds=500))
            status, reply = self.heartbeat(sent=T0 + timedelta(seconds=301))
        self.assertEqual((status, reply["error"]["code"]), (400, "stale_timestamp"))
        self.assertIn("+42.5 s", logs.output[0])
        self.assertIn("+301 s", logs.output[1])
        self.assertEqual(self.rows("SELECT clock_offset_ms FROM heartbeats ORDER BY ts_utc"), [(-5000,), (42500,)])

    def test_agents_route_needs_a_login(self):
        self.assertEqual(self.call("GET", "/api/v1/agents", headers={})[0], 401)


if __name__ == "__main__":
    unittest.main()
