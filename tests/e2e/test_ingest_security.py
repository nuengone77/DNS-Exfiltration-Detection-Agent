"""V-1: ingestion security tests S1-S6 against a real server on 127.0.0.1 (toy model).

docs/security_design.md is missing, so the meaning of S1-S6 is taken from docs/04_server.md
section 5 and contract section 3.
Run: .venv/Scripts/python -m unittest tests.e2e.test_ingest_security -v
"""
import http.client
import json
import logging
import sqlite3
import threading
import unittest
import unittest.mock
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta, timezone

from server.store import Store
from tests.e2e.harness import ZERO, FakeAgent, ServerCase, fixture_event


class TestIngestSecurity(ServerCase):
    def nothing_stored(self):
        self.assertEqual(self.rows("SELECT (SELECT COUNT(*) FROM batches), (SELECT COUNT(*) FROM events)"),
                         [(0, 0)])

    def body_of(self, *names, **options):
        return self.agent.body([fixture_event(n) for n in names or ("normal",)], **options)

    def test_s1_missing_or_wrong_token(self):
        body = self.body_of()
        token = self.agent.token
        for value in ("", "Bearer", "Bearer ", token, f"Basic {token}", f"bearer {token}", f"Bearer {token}x",
                      f"Bearer {token[:-1]}", "Bearer \xe9", f"Bearer {self.agent.credential.token_sha256}"):
            with self.subTest(value=value[:8]):
                status, reply = self.send(body, Authorization=value)
                self.assertEqual((status, reply["error"]["code"]), (401, "unauthorized"))
        headers = self.agent.headers(body)
        del headers["Authorization"]
        self.assertEqual(self.call("POST", "/v1/events", body, headers)[0], 401)
        self.nothing_stored()

    def test_s2_unregistered_agent_or_wrong_agent_id(self):
        stranger = FakeAgent("win-vm-99")  # never registered
        event = {**fixture_event("normal"), "agent_id": "win-vm-99"}
        self.assertEqual(self.send(stranger.body([event]), agent=stranger)[0], 401)
        # A registered agent that names another agent, registered or not, in the batch.
        for claimed in ("win-vm-01", "win-vm-99"):
            fake = FakeAgent(claimed)
            status, reply = self.send(fake.body([{**event, "agent_id": claimed}]), agent=self.other)
            self.assertEqual((status, reply["error"]["code"]), (403, "agent_id_mismatch"))
        self.nothing_stored()
        # Own batch, but one event names another agent: only that event is refused.
        _, reply = self.send(self.agent.body([event, fixture_event("encoded_name")]))
        self.assertEqual((reply["accepted"], reply["rejected"][0]["reason"]), (1, "agent_id_mismatch"))

    def test_s3_changed_body_or_signature(self):
        body = self.body_of("encoded_name")
        good = self.agent.headers(body)
        flipped = bytes([body[0] ^ 1]) + body[1:]
        reformatted = json.dumps(json.loads(body), indent=1).encode()  # same meaning, other bytes
        for changed in (flipped, body + b" ", body[:-1], b"", reformatted):
            self.assertEqual(self.call("POST", "/v1/events", changed, good)[0], 401)
        digest = good["X-Signature"].removeprefix("sha256=")
        for signature in ("", digest, "sha256=", "sha256=" + digest.upper(), "sha256=" + ZERO, "sha1=" + digest,
                          "sha256=" + digest[:-1], "\xe9"):
            self.assertEqual(self.send(body, **{"X-Signature": signature})[0], 401)
        # The right token with the other agent's key.
        self.assertEqual(self.send(body, **{"X-Signature": self.other.headers(body)["X-Signature"]})[0], 401)
        self.nothing_stored()
        self.assertEqual(self.send(body)[0], 200)

    def test_s3_signature_is_checked_before_parsing(self):
        self.assertEqual(self.send(b"not json", **{"X-Signature": "sha256=" + ZERO})[0], 401)
        self.assertEqual(self.send(b"not json")[0], 400)

    def test_s4_replay_window_both_directions(self):
        clock = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
        self.start(now=lambda: clock)
        for seconds, expected in ((-301, 400), (301, 400), (-300, 200), (300, 200)):
            with self.subTest(seconds):
                body = self.body_of(sent=clock + timedelta(seconds=seconds))
                self.assertEqual(self.send(body)[0], expected)

    def test_s4_captured_batch_is_useless_later(self):
        clock = [datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)]
        self.start(now=lambda: clock[0])
        body = self.body_of("encoded_name", sent=clock[0])
        self.assertEqual(self.send(body)[1]["status"], "accepted")
        self.assertEqual(self.send(body)[1]["status"], "duplicate")
        self.start(now=lambda: clock[0])  # the same after a server restart
        self.assertEqual(self.send(body)[1]["status"], "duplicate")
        clock[0] += timedelta(seconds=301)
        self.assertEqual(self.send(body)[1]["error"]["code"], "stale_timestamp")
        self.assertEqual(self.rows("SELECT COUNT(*) FROM events"), [(1,)])
        self.assertEqual(len(self.alerts()["alerts"]), 1)

    def test_s4_same_batch_sent_at_the_same_time(self):
        body = self.body_of("encoded_name")
        with ThreadPoolExecutor(8) as pool:
            replies = list(pool.map(lambda _: self.send(body), range(8)))
        self.assertEqual({status for status, _ in replies}, {200})
        self.assertEqual(sorted(r["status"] for _, r in replies), ["accepted"] + ["duplicate"] * 7)
        self.assertEqual(len(self.alerts()["alerts"]), 1)

    def test_s5_body_size_limit(self):
        body = self.body_of("encoded_name")
        self.start(max_body_bytes=len(body))
        self.assertEqual(self.send(body)[0], 200)  # exactly at the limit
        status, reply = self.send(body + b" ")
        self.assertEqual((status, reply["error"]["code"]), (413, "body_too_large"))
        # No Content-Length: the size is counted while reading.
        big = b"x" * (len(body) + 1)
        with closing(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)) as c:
            c.request("POST", "/v1/events", iter([big[:100], big[100:]]), self.agent.headers(big),
                      encode_chunked=True)
            self.assertEqual(c.getresponse().status, 413)
        self.assertEqual(self.call("GET", "/v1/health"), (200, {"status": "ok"}))

    def test_s6_rate_limit_is_per_agent(self):
        self.start(requests_per_s=0.01, burst=2)
        self.assertEqual([self.send(self.body_of())[0] for _ in range(2)], [200, 200])
        waiting = self.body_of()
        status, reply = self.send(waiting)
        self.assertEqual((status, reply["error"]["code"]), (429, "rate_limited"))
        self.assertGreaterEqual(int(self.reply_headers["Retry-After"]), 1)
        self.assertEqual(self.rows("SELECT MAX(batch_seq) FROM batches"), [(2,)])
        event = {**fixture_event("normal"), "agent_id": "win-vm-02"}
        self.assertEqual(self.send(self.other.body([event]), agent=self.other)[0], 200)
        # A stranger without the token cannot use up an agent's allowance, and gets 401, not 429.
        self.assertEqual(self.send(waiting, Authorization="Bearer wrong")[0], 401)

    def test_s6_health_answers_during_a_flood(self):
        self.start(requests_per_s=1, burst=5)
        stop, seen = threading.Event(), []

        def flood(headers):
            body = self.agent.body([fixture_event("normal")], seq=1)
            while not stop.is_set():
                seen.append(self.send(body, **headers)[0])

        threads = [threading.Thread(target=flood, args=(h,)) for h in ({}, {}, {}, {"Authorization": "Bearer x"})]
        for t in threads:
            t.start()
        try:
            for _ in range(20):
                self.assertEqual(self.call("GET", "/v1/health"), (200, {"status": "ok"}))
        finally:
            stop.set()
            for t in threads:
                t.join(10)
        self.assertLessEqual({200, 401, 429}, set(seen) | {200})
        self.assertGreater(seen.count(429), 0)
        self.assertGreater(seen.count(401), 0)
        self.assertLess(seen.count(200), 15)  # burst 5, then 1 per second

    def test_storage_failure_asks_the_agent_to_retry(self):
        body = self.body_of()
        with unittest.mock.patch.object(Store, "add_batch", side_effect=sqlite3.OperationalError("secret path")):
            with self.assertLogs("server", logging.ERROR) as logs:
                status, reply = self.send(body)
        self.assertEqual((status, reply["error"]["code"]), (503, "storage_unavailable"))
        self.assertNotIn("secret path", json.dumps(reply) + "".join(logs.output))
        self.assertEqual(self.send(body)[1]["status"], "accepted")


if __name__ == "__main__":
    unittest.main()
