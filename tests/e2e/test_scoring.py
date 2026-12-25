"""V-5: saving never waits for the model; failures, hangs, restarts and late scoring (S20). Toy model.

Run: .venv/Scripts/python -m unittest tests.e2e.test_scoring -v
"""
import json
import random
import threading
import time
import unittest
import unittest.mock
import uuid
from datetime import datetime, timedelta, timezone

import yaml

from common.schema import format_utc
from detection.engine import load_detector
from detection.pipeline import Pipeline
from server.store import Store
from tests.e2e.harness import ServerCase, fixture_event

CODED = "mfrggzdfmztwq2lk.x.test"
T0 = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)


def without_ids(alerts):
    return sorted(json.dumps({k: v for k, v in a.items() if k not in ("alert_id", "created_utc")}, sort_keys=True)
                  for a in alerts)


class FaultyDetector:
    """The toy detector, with a switch in front of it."""

    def __init__(self, real):
        self._real, self.fault = real, None

    def __getattr__(self, name):
        return getattr(self._real, name)

    def judge(self, qnames):
        if self.fault:
            self.fault(qnames)
        return self._real.judge(qnames)


class TestScoring(ServerCase):
    def setUp(self):
        self.clock, self.seq = T0, 0
        self.faulty = FaultyDetector(self.detector)
        super().setUp()

    def start(self, **options):
        super().start(**{"now": lambda: self.clock, "detector": self.faulty, "scoring_retry_s": 0.05, "burst": 1000,
                         "agent_silent_after_s": 10**6, **options})

    def event(self, qname, seconds=0):
        self.seq += 1
        e = fixture_event("encoded_name")
        return {**e, "event_id": str(uuid.uuid4()), "seq": self.seq,
                "ts_utc": format_utc(self.clock + timedelta(seconds=seconds)), "dns": {**e["dns"], "qname": qname}}

    def send_names(self, *names):
        status, reply = self.send(self.agent.body([self.event(n) for n in names], sent=self.clock))
        self.assertEqual((status, reply["accepted"]), (200, len(names)))

    def audit(self, *actions):
        return [(a, json.loads(d)) for a, d in self.rows("SELECT action, detail FROM audit_log ORDER BY id") if a in actions]

    def wait_for(self, condition, seconds=10):
        deadline = time.monotonic() + seconds
        while not condition():
            self.assertLess(time.monotonic(), deadline, "timed out")
            time.sleep(0.01)

    def test_s20_broken_model_loses_nothing_and_catches_up(self):
        attempts = []

        def broken(_):
            attempts.append(1)
            raise RuntimeError("secret detail")
        self.faulty.fault = broken
        with self.assertLogs("server.scoring") as logs:
            self.send_names(CODED, "www.example.com")
            self.wait_for(lambda: self.audit("scoring_unavailable"))
            self.assertEqual(self.rows("SELECT scored FROM events"), [(0,), (0,)])
            self.assertEqual(self.call("GET", "/v1/health"), (200, {"status": "ok"}))
            self.send_names(CODED)
            self.assertEqual(self.app.state.scoring.problem, "scoring failed (RuntimeError)")
            seen = len(attempts)
            self.wait_for(lambda: len(attempts) >= seen + 4)  # at least two more retries
            self.faulty.fault = None
            self.wait_for(lambda: self.audit("scoring_available"))
        self.assertEqual(len(self.alerts()["alerts"]), 2)
        self.assertNotIn("secret detail", "".join(logs.output))
        self.assertEqual(len(self.audit("scoring_unavailable", "scoring_available")), 2)  # not one per retry

    def test_s20_hanging_model_does_not_block_receiving(self):
        release = threading.Event()
        self.addCleanup(release.set)
        self.faulty.fault = lambda _: release.wait(20)
        self.start(scoring_timeout_s=0.3)
        with self.assertLogs("server.scoring"):
            started = time.monotonic()
            self.send_names(CODED)
            self.assertLess(time.monotonic() - started, 2)
            self.wait_for(lambda: self.audit("scoring_unavailable"))
            self.assertEqual(self.audit("scoring_unavailable")[0][1], {"reason": "the model takes too long"})
            self.send_names(CODED)
            self.assertEqual(self.call("GET", "/v1/health")[0], 200)
            release.set()
            self.wait_for(lambda: self.audit("scoring_available"))
        self.assertEqual(len(self.alerts()["alerts"]), 2)

    def test_one_bad_event_does_not_block_the_others(self):
        def picky(qnames):
            if any("poison" in q for q in qnames):
                raise ValueError("cannot score")
        self.faulty.fault = picky
        with self.assertLogs("server.scoring") as logs:
            self.send_names(CODED, CODED, "poison.x.test", CODED)
            self.wait_scored()
        self.assertEqual(self.rows("SELECT scored FROM events ORDER BY seq"), [(1,), (1,), (2,), (1,)])
        self.assertEqual(len(self.alerts()["alerts"]), 3)
        self.assertEqual(self.audit("event_not_scored")[0][1]["error"], "ValueError")
        self.assertIsNone(self.app.state.scoring.problem)
        self.assertNotIn("poison", "".join(logs.output))

    def test_without_a_model_events_wait_for_the_next_start(self):
        self.stop_all()
        with self.assertLogs("server.scoring"):
            self.start(detector=None, not_started="detection is not started: model.joblib differs from the pinned hash")
            self.send_names(CODED)
        self.assertEqual(self.rows("SELECT scored FROM events"), [(0,)])
        self.assertIn("pinned hash", self.audit("scoring_unavailable")[0][1]["reason"])
        self.stop_all()
        self.start()
        self.assertEqual(len(self.alerts()["alerts"]), 1)
        self.assertEqual(self.audit("detection_started")[-1][1]["model_id"], "toy")

    def test_non_ascii_name_from_agent_to_dashboard(self):
        self.start()
        name = "ภาษาไทยmfrggzdfmztwq2lk.Exfil-lab.test"
        self.send_names(name)
        self.wait_for(lambda: self.rows("SELECT COUNT(*) FROM events WHERE scored = 1") == [(1,)])
        self.assertEqual(self.rows("SELECT DISTINCT registered_domain FROM events"), [("exfil-lab.test",)])
        shown = [json.loads(b)["qname"] for b, in self.rows("SELECT body FROM alerts WHERE window_key IS NULL")]
        self.assertIn(name, shown)
        self.send_names("a.ไทย.test")
        self.assertEqual(self.rows("SELECT registered_domain FROM events WHERE seq = 2"), [("ไทย.test".encode().decode("latin-1").lower(),)])
        self.assertEqual(self.audit("event_unscorable"), [])

    def names(self, n, offset=0):
        return [f"w{i + offset:04d}.example.com" for i in range(n)]  # 5 characters each, not flagged by themselves

    def window_alerts(self):
        return [a for a in self.alerts("?limit=200")["alerts"] if a["kind"] == "window"]

    def test_window_survives_a_restart(self):
        self.send_names(*self.names(100))
        self.assertEqual(self.window_alerts(), [])
        self.wait_scored()
        self.stop_all()
        self.start()
        self.send_names(*self.names(60, offset=100))  # 100 + 60 names of 5 characters = 800
        self.assertEqual([a["window"]["volume"] for a in self.window_alerts()], [800, 800])
        self.stop_all()
        self.start()  # restoring the windows does not repeat the alerts
        self.send_names(*self.names(20, offset=160))
        self.assertEqual(len(self.window_alerts()), 2)

    def test_window_alert_is_not_lost_when_saving_fails(self):
        original, failures = Store.add_scores, [2]

        def flaky(store, *args):
            if failures[0]:
                failures[0] -= 1
                raise OSError("disk full")
            return original(store, *args)
        with unittest.mock.patch.object(Store, "add_scores", flaky), self.assertLogs("server.scoring"):
            self.send_names(*self.names(160))
            self.assertEqual(len(self.window_alerts()), 2)
        self.assertEqual(failures, [0])

    def test_dropped_windows_are_reported(self):
        cfg = yaml.safe_load(self.config.read_text(encoding="utf-8"))
        small = self.root / "small.yaml"
        small.write_text(yaml.safe_dump({**cfg, "max_names_per_window": 800, "max_names_per_agent": 1600}), encoding="utf-8")
        self.stop_all()
        self.start(detector=load_detector(small, self.root))
        with self.assertLogs("server.scoring", "WARNING"):
            for i in range(3):  # 900 names, each counted in two windows
                self.send_names(*[f"w{n:04d}.site{i}.test" for n in range(300)])
            self.wait_scored()
            self.wait_for(lambda: self.audit("windows_dropped"))
        self.assertEqual(self.audit("windows_dropped")[0][1]["agent_id"], "win-vm-01")

    def test_server_gives_the_same_alerts_as_the_library(self):
        rng, events = random.Random(9), []
        for i in range(1200):
            name = rng.choice([f"{rng.choice(['www', 'api', 'cdn'])}.site{rng.randint(1, 9)}.example.com",
                               "".join(rng.choices("abcdefghijklmnopqrstuvwxyz234567", k=30)) + ".x.test",
                               f"w{rng.randint(0, 9999):04d}.trusted-zone.test"])
            events.append(self.event(name, seconds=i * 3))
        for i in range(0, 1200, 300):
            self.assertEqual(self.send(self.agent.body(events[i:i + 300], sent=self.clock))[0], 200)
        self.wait_scored()
        saved = [json.loads(b) for (b,) in self.rows("SELECT body FROM alerts")]
        offline = Pipeline(load_detector(self.config, self.root))
        expected = offline.apply(events, offline.judge(events), T0)
        self.assertGreater(sum(a["kind"] == "window" for a in expected), 4)
        self.assertEqual(without_ids(saved), without_ids(expected))
        runs = self.rows("SELECT SUM(events), MIN(seconds) FROM scoring_runs")[0]
        self.assertEqual(runs[0], 1200)
        self.assertGreater(runs[1], 0)


if __name__ == "__main__":
    unittest.main()
