"""Shared by the end-to-end tests: a toy model, a fake agent, and a real server on 127.0.0.1."""
import contextlib
import hashlib
import hmac
import http.client
import json
import random
import secrets
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

import joblib
import sklearn
import uvicorn
import yaml
from sklearn.ensemble import RandomForestClassifier

from common.schema import first_error, format_utc
from detection.engine import load_detector
from features import FEATURE_NAMES, FEATURE_SPEC_VERSION
from features.build import build_feature_rows
from server.app import create_app
from server.config import AgentCredential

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
        "library_versions": {"scikit-learn": sklearn.__version__},
        "created_utc": "2026-12-22T00:00:00+00:00", "algorithm": "RandomForestClassifier",
        "training_data": [{"name": "toy", "version_or_date": "made up"}],
        "validation_metrics": {"pr_auc": 0.5, **{f"at_{t}": {"recall": 0.5, "fpr": 0.1, "precision": 0.5}
                                                 for t in thresholds}},
        "warnings": ["toy warning"], "known_limitations": ["toy limit"]}), encoding="utf-8")
    (root / "allow.txt").write_text("# toy\ntrusted-zone.test\n", encoding="utf-8")
    config = root / "detection.yaml"
    manifest_sha256 = hashlib.sha256((folder / "manifest.json").read_bytes()).hexdigest()
    window_rule = {"windows_s": [600, 3600], "v_min": 800, "f_min": 10, "m2_high_enabled": False,
                   "max_names_per_window": 5000, "max_names_per_agent": 200000, "incident_gap_s": 120}
    config.write_text(yaml.safe_dump({**window_rule, "manifest_sha256": manifest_sha256, "model_dir": "toy", "model_id": "toy", "model_sha256": digest,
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

    def heartbeat(self, sent=None, **changes):
        beat = json.loads((FIXTURES / "heartbeat.json").read_text(encoding="utf-8"))
        return json.dumps({**beat, "agent_id": self.agent_id,
                           "ts_utc": format_utc(sent or datetime.now(timezone.utc)), **changes}).encode()

    def headers(self, body):
        return {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json",
                "X-Signature": "sha256=" + hmac.new(self.key, body, hashlib.sha256).hexdigest()}


class ServerCase(unittest.TestCase):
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
        self._stops = []
        self.start()

    def start(self, **options):
        agents = {a.agent_id: a.credential for a in (self.agent, self.other)}
        app = self.app = create_app(agents, options.pop("detector", self.detector), self.db, **options)
        sock = socket.create_server(("127.0.0.1", 0))
        self.port = sock.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(app, log_config=None, lifespan="on"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()

        def stop():
            server.should_exit = True
            thread.join(10)
            sock.close()
        self._stops.append(stop)
        self.addCleanup(stop)
        deadline = time.monotonic() + 10
        while not server.started:
            self.assertLess(time.monotonic(), deadline, "server did not start")
            time.sleep(0.01)

    def stop_all(self):
        while self._stops:
            self._stops.pop()()

    def session(self, username="tester", role="admin"):
        """A Cookie header of a new session. Skips the password check, which test_dashboard_api covers."""
        store, token = self.app.state.accounts._store, secrets.token_urlsafe(32)
        now = format_utc(self.app.state.now())
        with contextlib.suppress(sqlite3.IntegrityError):
            store.add_account(username, role, "no password", now)
        self.assertTrue(store.open_session(hashlib.sha256(token.encode()).hexdigest(), username, "no password", now, ""))
        return {"Cookie": f"session={token}"}

    def call(self, method, path, body=None, headers=None):
        if headers is None and path.startswith("/api/"):
            headers = self.session()
        with closing(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)) as c:
            c.request(method, path, body, headers or {})
            r = c.getresponse()
            data = json.loads(r.read())
            self.reply_headers = r.headers
        if r.status != 200:
            self.assertIsNone(first_error("api#error", data))
        return r.status, data

    def send(self, body, agent=None, **headers):
        return self.call("POST", "/v1/events", body, {**(agent or self.agent).headers(body), **headers})

    def beat(self, body, agent=None, **headers):
        return self.call("POST", "/v1/heartbeat", body, {**(agent or self.agent).headers(body), **headers})

    def wait_scored(self):
        deadline = time.monotonic() + 10
        while self.rows("SELECT COUNT(*) FROM events WHERE scored = 0") != [(0,)]:
            self.assertLess(time.monotonic(), deadline, "events were not scored")
            time.sleep(0.01)

    def alerts(self, query=""):
        self.wait_scored()
        status, data = self.call("GET", "/api/v1/alerts" + query)
        self.assertEqual((status, first_error("api#alerts", data)), (200, None))
        return data

    def rows(self, sql):
        with closing(sqlite3.connect(self.db)) as db:
            return db.execute(sql).fetchall()
