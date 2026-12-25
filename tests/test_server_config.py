"""server/config.py and server/ratelimit.py, and starting the server from a config file."""
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path

import yaml

from server.config import ROOT, ConfigError, load_config
from server.ratelimit import RateLimiter
from tests.e2e.harness import FakeAgent, fixture_event, write_toy_model


class ConfigCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.agent = FakeAgent("win-vm-01")
        self.raw = yaml.safe_load((ROOT / "configs" / "server.example.yaml").read_text(encoding="utf-8"))
        self.raw["agents"][0]["token_sha256"] = self.agent.credential.token_sha256
        self.write_key("secrets/win-vm-01.key", self.agent.key.hex() + "\n")

    def write_key(self, name, text, mode=0o600):
        path = self.root / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(text, encoding="ascii")
        path.chmod(mode)

    def load(self):
        path = self.root / "server.yaml"
        path.write_text(yaml.safe_dump(self.raw), encoding="utf-8")
        return load_config(path, self.root)


class TestConfig(ConfigCase):
    def test_example_loads_once_filled_in(self):
        config = self.load()
        self.assertEqual(config.agents["win-vm-01"], self.agent.credential)
        self.assertEqual((config.replay_window_s, config.max_body_bytes, config.agent_silent_after_s),
                         (300, 1048576, 120))  # contract defaults
        self.assertNotIn(self.agent.key.hex(), repr(config))
        self.assertNotIn(repr(self.agent.key), repr(config))

    def test_unedited_example_is_refused(self):
        with self.assertRaisesRegex(ConfigError, "token_sha256"):
            load_config(ROOT / "configs" / "server.example.yaml")

    def test_bind_address(self):
        for ip in ("0.0.0.0", "::", "8.8.8.8", "224.0.0.1", "localhost", ""):
            with self.subTest(ip), self.assertRaisesRegex(ConfigError, "bind_ip"):
                self.raw["bind_ip"] = ip
                self.load()

    def test_wrong_settings(self):
        for key, value in (("port", "8000"), ("port", 80), ("max_body_bytes", 0), ("replay_window_s", True),
                           ("rate_limit", {"requests_per_s": 0, "burst": 1}), ("agents", []), ("extra", 1)):
            with self.subTest(key=key, value=value):
                good = dict(self.raw)
                self.raw[key] = value
                with self.assertRaises(ConfigError):
                    self.load()
                self.raw = good
        del self.raw["replay_window_s"]
        with self.assertRaises(ConfigError):
            self.load()

    def test_bad_key_file_is_refused_without_showing_it(self):
        for text in ("", "short", self.agent.key.hex()[:-2], self.agent.key.hex() + "00", "z" * 64):
            self.write_key("secrets/win-vm-01.key", text)
            with self.assertRaises(ConfigError) as caught:
                self.load()
            if text:
                self.assertNotIn(text, str(caught.exception))
        (self.root / "secrets" / "win-vm-01.key").unlink()
        with self.assertRaisesRegex(ConfigError, "missing"):
            self.load()

    @unittest.skipUnless(os.name == "posix", "file modes are checked on Linux only")
    def test_key_readable_by_others_is_refused(self):
        self.write_key("secrets/win-vm-01.key", self.agent.key.hex(), 0o644)
        with self.assertRaisesRegex(ConfigError, "chmod 600"):
            self.load()

    def test_agents_cannot_share_an_id_token_or_key(self):
        first, second = self.raw["agents"][0], FakeAgent("win-vm-02")
        self.write_key("secrets/2.key", second.key.hex())
        other = {"agent_id": "win-vm-02", "token_sha256": second.credential.token_sha256,
                 "hmac_key_file": "secrets/2.key"}
        self.raw["agents"] = [first, other]
        self.assertEqual(len(self.load().agents), 2)
        for field in other:
            with self.subTest(field), self.assertRaises(ConfigError):
                self.raw["agents"] = [first, {**other, field: first[field]}]
                self.load()


class TestRateLimiter(unittest.TestCase):
    def test_burst_then_refill(self):
        now = [100.0]
        limiter = RateLimiter(0.5, 2, clock=lambda: now[0])  # one request every 2 s
        self.assertEqual([limiter.retry_after("a") for _ in range(4)], [0, 0, 2, 2])
        self.assertEqual(limiter.retry_after("b"), 0)
        now[0] += 1
        self.assertEqual(limiter.retry_after("a"), 1)
        now[0] += 1
        self.assertEqual([limiter.retry_after("a") for _ in range(2)], [0, 2])
        now[0] += 1000  # unused time does not add up beyond the burst
        self.assertEqual([limiter.retry_after("a") for _ in range(3)], [0, 0, 2])


class TestStartCommand(ConfigCase):
    def run_server(self):
        self.raw.update(bind_ip="127.0.0.1", db_path=str(self.root / "db" / "server.db"),
                        detection_config=str(self.root / "detection.yaml"))
        self.raw["agents"][0]["hmac_key_file"] = str(self.root / "secrets" / "win-vm-01.key")
        with socket.create_server(("127.0.0.1", 0)) as s:
            self.raw["port"] = s.getsockname()[1]
        self.load()
        self.log = open(self.root / "log.txt", "w+", encoding="utf-8")
        self.addCleanup(self.log.close)
        python, env = sys.executable, dict(os.environ)
        if os.name == "nt" and sys.prefix != sys.base_prefix:
            # The venv's python.exe only starts the real one, so kill() would hit the wrong process.
            python, env["__PYVENV_LAUNCHER__"] = sys._base_executable, sys.executable
        process = subprocess.Popen([python, "-m", "server", "--config", str(self.root / "server.yaml")],
                                   cwd=ROOT, env=env, stdout=self.log, stderr=subprocess.STDOUT)

        def stop():
            process.kill()
            process.wait(10)
        self.addCleanup(stop)
        return process, f"http://127.0.0.1:{self.raw['port']}"

    def write_absolute_detection_config(self):
        path = write_toy_model(self.root)
        cfg = yaml.safe_load(path.read_text(encoding="utf-8"))  # absolute paths: root is the repository
        cfg.update(model_dir=str(self.root / "toy"), allowlist_path=str(self.root / "allow.txt"))
        path.write_text(yaml.safe_dump(cfg), encoding="utf-8")

    def wait_ready(self, process, url):
        deadline = time.monotonic() + 60
        while True:
            try:
                urllib.request.urlopen(url + "/v1/health", timeout=2).close()
                break
            except OSError:
                self.assertIsNone(process.poll(), self.output())
                self.assertLess(time.monotonic(), deadline, self.output())
                time.sleep(0.1)

    def output(self):
        return (self.root / "log.txt").read_text(encoding="utf-8")

    def test_starts_accepts_a_batch_and_logs_no_secret(self):
        self.write_absolute_detection_config()
        process, url = self.run_server()
        self.wait_ready(process, url)
        body = self.agent.body([fixture_event("encoded_name")])
        request = urllib.request.Request(url + "/v1/events", body, self.agent.headers(body))
        with urllib.request.urlopen(request, timeout=10) as reply:
            self.assertEqual(json.load(reply)["accepted"], 1)
            self.assertIsNone(reply.headers["Server"])
        with self.assertRaises(urllib.error.HTTPError) as caught:  # no login exists yet
            urllib.request.urlopen(url + "/api/v1/alerts", timeout=10)
        self.assertEqual(caught.exception.code, 401)
        caught.exception.close()
        log = self.output()
        for secret in (self.agent.token, self.agent.key.hex(), self.agent.credential.token_sha256, "exfil-lab"):
            self.assertNotIn(secret, log)

    def test_s17_changed_model_is_not_used_but_events_are_saved(self):
        self.write_absolute_detection_config()
        with open(self.root / "toy" / "model.joblib", "ab") as f:
            f.write(b"x")
        process, url = self.run_server()
        self.wait_ready(process, url)
        body = self.agent.body([fixture_event("encoded_name")])
        with urllib.request.urlopen(urllib.request.Request(url + "/v1/events", body, self.agent.headers(body)),
                                    timeout=10) as reply:
            self.assertEqual(json.load(reply)["accepted"], 1)
        self.assertIn("scoring is unavailable: detection is not started: model.joblib differs", self.output())
        with closing(sqlite3.connect(self.root / "db" / "server.db")) as db:
            self.assertEqual(db.execute("SELECT scored FROM events").fetchall(), [(0,)])
            (reason,), = db.execute("SELECT detail FROM audit_log WHERE action = 'scoring_unavailable'")
            (started,), = db.execute("SELECT detail FROM audit_log WHERE action = 'server_started'")
        self.assertIn("pinned hash", reason)
        started = json.loads(started)
        self.assertEqual((started["bind_ip"], started["replay_window_s"]), ("127.0.0.1", self.raw["replay_window_s"]))
        self.assertNotIn(self.agent.credential.token_sha256, str(started))


if __name__ == "__main__":
    unittest.main()
