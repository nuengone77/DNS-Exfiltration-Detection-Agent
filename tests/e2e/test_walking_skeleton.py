"""P0 walking skeleton: fake agent -> signed batch -> server -> alert -> GET /api/v1/alerts.

Real HTTP on 127.0.0.1 with a random port. The model is a TOY trained here on made-up
names: these tests show that the parts connect, and say nothing about detection quality.

Run: .venv/Scripts/python -m unittest tests.e2e.test_walking_skeleton -v
"""
import hashlib
import hmac
import http.client
import inspect
import json
import logging
import random
import secrets
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
import unittest.mock
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import joblib
import sklearn
import uvicorn
import yaml
from sklearn.ensemble import RandomForestClassifier

from common.schema import first_error, format_utc
from detection.engine import DetectionConfigError, load_detector
from features import FEATURE_NAMES, FEATURE_SPEC_VERSION
from features.build import build_feature_rows
from server.app import AgentCredential, create_app, deny_everyone

FIXTURES = Path(__file__).resolve().parents[2] / "contract" / "fixtures"
ZERO = "0" * 64


def fixture_event(name):
    return json.loads((FIXTURES / "events" / f"{name}.json").read_text(encoding="utf-8"))["event"]


def write_toy_model(root: Path) -> Path:
    rng = random.Random(1)
    words = ["www", "mail", "api", "cdn", "storage", "login", "img", "static", "news", "shop"]
    benign = [f"{rng.choice(words)}{rng.choice(['', '1', '2'])}.example.com" for _ in range(200)]
    coded = ["".join(rng.choices("abcdefghijklmnopqrstuvwxyz234567", k=rng.randint(14, 40))) + ".x.test"
             for _ in range(200)]
    model = RandomForestClassifier(n_estimators=20, random_state=1)
    model.fit(build_feature_rows(benign + coded), [0] * 200 + [1] * 200)
    folder = root / "toy"
    folder.mkdir()
    joblib.dump(model, folder / "model.joblib")
    digest = hashlib.sha256((folder / "model.joblib").read_bytes()).hexdigest()
    thresholds = {"t_med": 0.3, "t_high": 0.7}
    (folder / "manifest.json").write_text(json.dumps({
        "model_id": "toy", "model_sha256": digest, "feature_spec_version": FEATURE_SPEC_VERSION,
        "feature_names": list(FEATURE_NAMES), "thresholds": thresholds,
        "library_versions": {"scikit-learn": sklearn.__version__}}), encoding="utf-8")
    (root / "allow.txt").write_text("# toy\ntrusted-zone.test\n", encoding="utf-8")
    config = root / "detection.yaml"
    config.write_text(yaml.safe_dump({"model_dir": "toy", "model_id": "toy", "model_sha256": digest,
                                      "allowlist_path": "allow.txt", **thresholds}), encoding="utf-8")
    return config


class FakeAgent:
    """Signs and sends like the real agent will (contract section 3)."""

    def __init__(self, agent_id):
        self.agent_id, self.token, self.key = agent_id, secrets.token_urlsafe(32), secrets.token_bytes(32)
        self.seq = 0

    @property
    def credential(self):
        return AgentCredential(hashlib.sha256(self.token.encode()).hexdigest(), self.key)

    def body(self, events, seq=None, sent=None, **extra):
        self.seq = self.seq + 1 if seq is None else self.seq
        return json.dumps({"schema_version": "2.0", "agent_id": self.agent_id,
                           "batch_seq": self.seq if seq is None else seq,
                           "ts_sent_utc": format_utc(sent or datetime.now(timezone.utc)),
                           "chain_head": ZERO, "agent_version": "0.0.0", "config_sha256": ZERO,
                           "events": events, **extra}).encode()

    def headers(self, body):
        return {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json",
                "X-Signature": "sha256=" + hmac.new(self.key, body, hashlib.sha256).hexdigest()}


class TestWalkingSkeleton(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        cls.config = write_toy_model(cls.root)
        cls.detector = load_detector(cls.config, cls.root)

    def setUp(self):
        self.agent, self.other = FakeAgent("win-vm-01"), FakeAgent("win-vm-02")
        self.db = self.root / f"{self.id().rsplit('.', 1)[-1]}.db"
        self.start()

    def start(self, **options):
        agents = {a.agent_id: a.credential for a in (self.agent, self.other)}
        options = {"require_analyst": lambda: None, **options}
        app = create_app(agents, options.pop("detector", self.detector), self.db, **options)
        sock = socket.create_server(("127.0.0.1", 0))
        self.port = sock.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(app, log_config=None, lifespan="off"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()

        def stop():
            server.should_exit = True
            thread.join(10)
            sock.close()
        self.addCleanup(stop)
        deadline = time.monotonic() + 10
        while not server.started:
            self.assertLess(time.monotonic(), deadline, "server did not start")
            time.sleep(0.01)

    def call(self, method, path, body=None, headers=None):
        with closing(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)) as c:
            c.request(method, path, body, headers or {})
            r = c.getresponse()
            data = json.loads(r.read())
        if r.status != 200:
            self.assertIsNone(first_error("api#error", data))
        return r.status, data

    def send(self, body, agent=None, **headers):
        return self.call("POST", "/v1/events", body, {**(agent or self.agent).headers(body), **headers})

    def alerts(self, query=""):
        status, data = self.call("GET", "/api/v1/alerts" + query)
        self.assertEqual((status, first_error("api#alerts", data)), (200, None))
        return data

    def rows(self, sql):
        with closing(sqlite3.connect(self.db)) as db:
            return db.execute(sql).fetchall()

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
        self.assertEqual(self.rows("SELECT COUNT(*), SUM(scored) FROM events"), [(3, 3)])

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

    def test_scoring_failure_keeps_events(self):
        class Broken:
            def judge(self, qnames):
                raise RuntimeError("toy failure")
        self.start(detector=Broken())
        with self.assertLogs("server", logging.ERROR):
            status, reply = self.send(self.agent.body([fixture_event("encoded_name")]))
        self.assertEqual((status, reply["accepted"]), (200, 1))
        self.assertEqual(self.rows("SELECT scored FROM events"), [(0,)])

    def test_dashboard_refuses_by_default(self):
        self.assertIs(inspect.signature(create_app).parameters["require_analyst"].default, deny_everyone)
        self.start(require_analyst=deny_everyone)
        self.assertEqual(self.call("GET", "/api/v1/alerts")[0], 401)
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
