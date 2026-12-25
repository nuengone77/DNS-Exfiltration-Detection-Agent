"""AG-4: the real agent code against the real server. No event may be lost or stored twice.

Only the Windows log is a stand-in (FakeLog). A relay between the two cuts, changes and copies messages.
Run: .venv/Scripts/python -m unittest tests.e2e.test_agent_sender -v
"""
import contextlib
import io
import itertools
import json
import logging
import os
import random
import socket
import tempfile
import threading
import time
import unittest
from collections import Counter
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from agent import heartbeat as heartbeat_module
from agent import sender as sender_module
from agent.collector import Collector
from agent.config import AgentConfig, ConfigError
from agent.link import Link, read_secrets
from agent.sender import Sender
from agent.spool import Spool, verify
from agent.sysmon import to_event
from agent.usage import CpuMeter
from common.schema import first_error, format_utc
from lab import check_server
from tests.e2e.harness import ServerCase
from tests.test_agent import FakeLog


class Crash(BaseException):
    """Like a power cut: no handler of the program may run after it."""


class Relay:
    """Passes requests on. `on_request` may change the bytes or return None (never arrives); `drop_reply` loses the answer."""

    def __init__(self, port):
        self.port, self.bodies, self.on_request, self.drop_reply = port, [], lambda x: x, False
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.own_port = self.listener.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            with client:
                try:
                    self._one(client)
                except OSError:
                    pass

    def _one(self, client):
        client.settimeout(10)
        data = b""
        while b"\r\n\r\n" not in data:
            data += client.recv(65536)
        head, _, body = data.partition(b"\r\n\r\n")
        length = next(int(x.split(b":")[1]) for x in head.split(b"\r\n") if x.lower().startswith(b"content-length:"))
        while len(body) < length:
            body += client.recv(65536)
        self.bodies.append(body)
        data = self.on_request(head + b"\r\n\r\n" + body)
        if data is None:
            return
        with socket.create_connection(("127.0.0.1", self.port), timeout=10) as server:
            server.sendall(data.replace(b"Host:", b"Connection: close\r\nHost:", 1))
            reply = b"".join(iter(lambda: server.recv(65536), b""))
        if not self.drop_reply:
            client.sendall(reply)


class SenderCase(ServerCase):
    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.relay = Relay(self.port)
        self.addCleanup(self.relay.listener.close)
        self.log = FakeLog()
        self.clock = None  # or a fixed time for the agent
        self.config = AgentConfig("win-vm-01", "x", "oldest", 0.01, 1000, self.folder, 5000, 10**9,
                                  "127.0.0.1", self.relay.own_port, self.folder, 0.01, 10, 900_000, 30, "ab" * 32)
        logger = logging.getLogger("agent")
        self.messages = []
        handler = logging.Handler()
        handler.emit = lambda r: self.messages.append(r.getMessage())
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
        self.addCleanup(setattr, logger, "propagate", True)
        self.addCleanup(logger.removeHandler, handler)
        self.spool = None
        self.addCleanup(self.close_agent)
        self.restart_agent()

    def close_agent(self):
        if self.spool:
            self.spool.close()

    def restart_agent(self, **changes):
        self.close_agent()
        self.config = replace(self.config, **changes)
        self.spool = Spool(self.folder, self.config.spool_file_max_bytes, self.config.spool_max_bytes)
        self.collector = Collector(self.config, self.log, self.spool)
        self.collector.begin()
        self.sender = Sender(self.config, self.spool, Link(self.config, self.agent.token, self.agent.key),
                             lambda: format_utc(self.clock or datetime.now(timezone.utc)))

    def restart_server(self, **options):
        self.stop_all()
        self.start(**{"requests_per_s": 10**6, "burst": 10**6, **options})
        self.relay.port = self.port

    def collect(self, count):
        self.log.add(count)
        self.collector.poll()

    def send_all(self, limit=200):
        for _ in range(limit):
            if self.spool.state.sent_seq == self.spool.state.seq:
                return
            self.sender.step()
        self.fail(f"still waiting: {self.messages[-1:]}")

    def stored(self):
        return [tuple(r) for r in self.rows("SELECT seq, json_extract(body, '$.dns.qname') FROM events ORDER BY rowid")]

    def check(self, count, missing=()):
        """The server has these events exactly once and in order, and the agent knows it."""
        self.assertEqual(self.stored(), [(i, f"n{i}.test") for i in range(1, count + 1) if i not in missing])
        self.assertEqual((self.spool.state.sent_seq, self.spool.state.batch), (count, None))
        self.assertEqual(self.rows("SELECT COUNT(*), MIN(batch_seq), MAX(batch_seq) FROM batches")[0][0], self.spool.state.batch_seq)


    def check_server(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            return check_server.main(["--db", str(self.db)]), "missing 3" in out.getvalue()


class TestSending(SenderCase):
    def test_batches(self):
        self.collect(35)
        self.send_all()
        self.check(35)
        batches = [json.loads(b) for b in self.relay.bodies]
        self.assertEqual([(b["batch_seq"], len(b["events"])) for b in batches], [(1, 10), (2, 10), (3, 10), (4, 5)])
        lines = [json.loads(x) for p in self.spool.files() for x in p.read_text().splitlines()]
        self.assertEqual([e for b in batches for e in b["events"]], [x["event"] for x in lines])
        for batch in batches:
            self.assertIsNone(first_error("batch", batch))
            self.assertEqual(batch["chain_head"], lines[batch["events"][-1]["seq"] - 1]["hash"])
            self.assertEqual((batch["config_sha256"], batch["agent_version"]), ("ab" * 32, "0.1.0"))
        self.assertEqual(self.check_server(), (0, False))
        self.assertEqual(self.sender.step(), 0.01)  # nothing to do
        self.assertEqual(len(self.relay.bodies), 4)

    def test_size_limit(self):
        self.restart_agent(max_batch_bytes=2000)
        self.collect(20)
        self.send_all()
        self.check(20)
        self.assertLess(max(map(len, self.relay.bodies)), 2000 + 500)
        self.restart_agent(max_batch_bytes=1)  # smaller than one event: still one by one, not stuck
        self.collect(3)
        self.send_all()
        self.check(23)

    def test_server_away_and_back(self):  # S7
        self.collect(15)
        self.sender.step()
        self.stop_all()
        waits = [self.sender.step()]  # really away; then cut by the relay, which is faster on Windows
        self.relay.on_request = lambda data: None
        waits += [self.sender.step() for _ in range(8)]
        self.relay.on_request = lambda data: data
        self.assertTrue(all(0.5 * min(60, 2**i) <= w <= min(60, 2**i) for i, w in enumerate(waits)), waits)
        self.collect(25)  # collecting does not depend on the server
        self.assertEqual((self.spool.state.seq, self.spool.state.sent_seq), (40, 10))
        self.assertEqual(len(set(self.messages)), len(self.messages))  # not at every attempt
        self.restart_agent()
        self.restart_server()
        self.send_all()
        self.check(40)

    def test_lost_reply(self):
        """The server has the batch but the agent does not know it."""
        self.collect(10)
        self.relay.drop_reply = True
        self.sender.step()
        self.assertEqual((len(self.stored()), self.spool.state.sent_seq), (10, 0))
        self.collect(5)
        self.restart_agent(config_sha256="cd" * 32)  # even with other settings: the same bytes
        self.sender.step()
        self.relay.drop_reply = False
        self.send_all()
        self.check(15)
        self.assertEqual(len(set(self.relay.bodies[:3])), 1)
        self.assertEqual(self.rows("SELECT COUNT(*) FROM audit_log WHERE action = 'batch_duplicate'"), [(2,)])

    def test_waited_too_long(self):  # CR-004
        self.collect(10)
        self.clock = datetime.now(timezone.utc) - timedelta(seconds=400)
        self.relay.on_request = lambda data: None
        self.sender.step()
        self.relay.on_request, self.clock = lambda data: data, None
        self.sender.step()
        self.check(10)
        first, again, signed_again = map(json.loads, self.relay.bodies)
        self.assertEqual(first, again)
        self.assertNotEqual(again.pop("ts_sent_utc"), signed_again.pop("ts_sent_utc"))
        self.assertEqual(again, signed_again)

    def test_wrong_clock(self):
        self.clock = datetime.now(timezone.utc) + timedelta(seconds=400)
        self.collect(10)
        for _ in range(3):
            self.sender.step()
        self.assertEqual((self.stored(), self.spool.state.sent_seq), ([], 0))
        self.assertIn("Compare the clocks", self.messages[-1])
        self.clock = None
        self.send_all()
        self.check(10)

    def test_changed_on_the_way(self):  # S3
        self.collect(10)
        self.relay.on_request = lambda data: data.replace(b"n7.test", b"n8.test")
        self.sender.step()
        self.assertEqual((self.stored(), self.spool.state.sent_seq), ([], 0))
        self.assertIn("401", self.messages[-1])
        self.relay.on_request = lambda data: data
        self.send_all()
        self.check(10)

    def test_copied_message(self):  # S4
        self.collect(10)
        captured = []
        self.relay.on_request = lambda data: captured.append(data) or data
        self.send_all()

        def replay():
            with socket.create_connection(("127.0.0.1", self.port), timeout=10) as s:
                s.sendall(captured[0].replace(b"Host:", b"Connection: close\r\nHost:", 1))
                return b"".join(iter(lambda: s.recv(65536), b""))
        self.assertIn(b'"duplicate"', replay())
        self.restart_server(now=lambda: datetime.now(timezone.utc) + timedelta(seconds=400))
        self.assertIn(b"stale_timestamp", replay())
        self.check(10)

    def test_wrong_token_or_key(self):
        self.collect(10)
        for token, key in (("X" * 43, self.agent.key), (self.agent.token, b"x" * 32), (self.other.token, self.other.key)):
            bad = Sender(self.config, self.spool, Link(self.config, token, key))
            bad.step()
            self.assertRegex(self.messages[-1], r"\((401|403) ")
        self.assertEqual(self.spool.state.sent_seq, 0)
        self.send_all()
        self.check(10)
        for secret in (self.agent.token, self.agent.key.hex(), self.other.token, "X" * 43):
            self.assertNotIn(secret, " ".join(self.messages) + (self.folder / "state.json").read_text())

    def test_agent_forgot_its_state(self):
        self.collect(10)
        self.send_all()
        self.close_agent()
        for p in self.folder.iterdir():
            p.unlink()
        self.spool, self.log = None, FakeLog()
        self.restart_agent()
        self.collect(12)
        for _ in range(3):
            self.sender.step()
        self.assertIn("409", self.messages[-1])
        self.assertIn("new agent name", self.messages[-1])
        self.assertEqual((self.spool.state.sent_seq, len(self.stored())), (0, 10))

    def test_too_fast(self):
        self.restart_server(requests_per_s=0.2, burst=1)
        self.collect(20)
        self.sender.step()
        self.assertGreaterEqual(self.sender.step(), 4)  # Retry-After, not the shorter first step of its own
        self.assertIn("429", self.messages[-1])

    def test_server_smaller_than_the_batch(self):
        self.restart_server(max_body_bytes=1024)
        self.collect(10)
        self.sender.step()
        self.assertIn("max_body_bytes", self.messages[-1])
        self.restart_server()
        self.send_all()
        self.check(10)


class TestChangedSpool(SenderCase):
    def change(self, change):
        path = self.spool.files()[-1]
        lines = path.read_bytes().splitlines(keepends=True)
        change(lines)
        path.write_bytes(b"".join(lines))

    def gaps(self):
        return self.rows("SELECT SUM(json_extract(detail, '$.missing')) FROM audit_log WHERE action = 'seq_gap'")[0][0]

    def setUp(self):
        super().setUp()
        self.collect(3)
        self.send_all()
        self.restart_agent(spool_file_max_bytes=10**6)

    def test_changed_event_is_not_signed(self):
        """Otherwise a change on the disk would reach the server with a valid signature."""
        self.collect(9)
        self.change(lambda x: x.__setitem__(5, x[5].replace(b".test", b".best")))
        self.send_all()
        self.check(12, missing=(6,))
        self.assertEqual((self.spool.state.damaged, self.gaps()), (1, 1))
        self.assertIn("1 events were changed or removed", " ".join(self.messages))

    def test_removed(self):
        self.collect(9)
        self.change(lambda x: x.__delitem__(slice(4, 7)))
        self.send_all()
        self.check(12, missing=(5, 6, 7))
        self.assertEqual((self.spool.state.damaged, self.gaps()), (3, 3))
        self.assertEqual(self.check_server(), (1, True))

    def test_added_or_swapped(self):
        self.collect(9)
        self.change(lambda x: x.insert(6, x[4]))
        self.change(lambda x: x.insert(9, b"garbage\n"))
        self.send_all()
        self.check(12)

    def test_last_event_changed(self):
        self.collect(4)
        self.change(lambda x: x.__setitem__(-1, x[-1].replace(b".test", b".best")))
        self.sender.step()
        self.assertEqual([self.sender.step() for _ in range(3)], [0.01] * 3)  # nothing sendable, no error, no endless loop
        self.collect(2)
        self.send_all()
        self.check(9, missing=(7,))
        self.assertEqual(self.spool.state.damaged, 1)

    def test_end_removed_is_counted_once(self):
        self.collect(4)
        self.change(lambda x: x.__delitem__(slice(-2, None)))
        self.restart_agent()
        self.collect(2)
        self.send_all()
        self.check(9, missing=(6, 7))
        self.assertEqual((self.spool.state.gap_events, self.spool.state.damaged), (2, 0))

    def test_batch_starts_while_the_collector_works(self):
        """What the sender noted meanwhile must survive when the collector saves."""
        self.collect(5)
        self.change(lambda x: x.__delitem__(4))
        self.relay.on_request = lambda data: None
        self.log.add(1)
        with mock.patch("agent.collector.to_event", side_effect=lambda *a: (self.sender.step(), to_event(*a))[1]):
            self.collector.poll()
        self.assertEqual((self.spool.state.batch["last"], self.spool.state.damaged, self.spool.state.seq), (8, 1, 9))

    def test_all_of_the_batch_gone(self):
        self.collect(4)
        self.relay.on_request = lambda data: None
        self.sender.step()
        self.relay.on_request = lambda data: data
        self.change(lambda x: x.__delitem__(slice(3, None)))
        self.restart_agent()
        self.sender.step()
        self.assertIsNone(self.spool.state.batch)
        self.collect(2)
        self.send_all()
        self.assertEqual([s for s, _ in self.stored()], [1, 2, 3, 8, 9])


class TestCrash(SenderCase):
    def test_at_every_step(self):
        """Stops at each write, before and after sending. Afterwards everything arrives once."""
        self.restart_server()
        for name in ("agent.spool.os.replace", "agent.spool.os.fsync", "http.client.HTTPConnection.request", "http.client.HTTPConnection.getresponse"):
            target, attribute = name.rsplit(".", 1)
            real = getattr(os if target.endswith("os") else __import__("http.client").client.HTTPConnection, attribute)
            for at, after in itertools.product((1, 2, 3), (False, True)):
                calls = itertools.count(1)

                def crash(*a, **k):
                    if next(calls) != at:
                        return real(*a, **k)
                    if after:
                        real(*a, **k)
                    raise Crash
                self.collect(12)
                with self.subTest(name=attribute, at=at, after=after), mock.patch(name, crash):
                    with self.assertRaises(Crash):
                        for _ in range(3):
                            self.sender.step()
                self.restart_agent()
        self.send_all()
        self.check(4 * 6 * 12)
        self.assertEqual((self.spool.problems, verify(self.folder), self.spool.state.damaged, self.spool.state.gap_events), ([], [], 0, 0))
        self.assertEqual(self.rows("SELECT COUNT(*) FROM audit_log WHERE action IN ('seq_gap', 'seq_reused')"), [(0,)])

    def test_state_cannot_be_written(self):
        self.collect(10)
        with mock.patch("agent.spool.os.replace", side_effect=PermissionError), mock.patch("agent.spool.time.sleep"):
            with self.assertRaises(OSError):
                self.sender.step()
            self.assertEqual(self.relay.bodies, [])  # not recorded, so not sent
        self.send_all()
        self.check(10)

    def test_everything_at_once(self):
        """Collector and sender run as in the program, with a small spool, while the server and the network come and go."""
        rng = random.Random(5)
        self.restart_server()
        self.restart_agent(spool_max_bytes=60_000, spool_file_max_bytes=8000, max_batch_events=7, max_events_per_poll=20)
        self.relay.on_request = lambda data: data if rng.random() < 0.8 else None
        with mock.patch.multiple(sender_module, _GAP_S=0.001, _RETRY_FIRST_S=0.002, _RETRY_MAX_S=0.05):
            for round_ in range(4):
                stop = threading.Event()
                threads = [threading.Thread(target=x.run, args=(stop,)) for x in (self.collector, self.sender)]
                for t in threads:
                    t.start()
                for i in range(12):
                    self.log.add(15)
                    self.relay.drop_reply = rng.random() < 0.3
                    if i == 6:
                        self.restart_server()
                    time.sleep(0.05)
                stop.set()
                for t in threads:
                    t.join(20)
                    self.assertFalse(t.is_alive())
                self.restart_agent()
            self.relay.on_request, self.relay.drop_reply = lambda data: data, False
            for _ in range(200):
                try:
                    self.collector.poll()
                except Exception as e:
                    self.assertEqual(type(e).__name__, "SpoolFull")
                self.sender.step()
                if self.spool.state.sent_seq == self.log.serial:
                    break
        self.assertEqual(self.spool.state.sent_seq, 4 * 12 * 15, self.messages[-3:])
        self.check(4 * 12 * 15)
        self.assertGreater(self.spool.state.first_seq, 1)  # old files were deleted meanwhile
        self.assertEqual((verify(self.folder), self.spool.state.damaged, self.spool.state.gap_events), ([], 0, 0))
        self.assertGreater(self.rows("SELECT COUNT(*) FROM audit_log WHERE action = 'batch_duplicate'")[0][0], 0)
        self.assertFalse([m for m in self.messages if "internal problem" in m])


class TestHeartbeat(SenderCase):
    def setUp(self):
        super().setUp()
        self.heart = self.new_heart()

    def new_heart(self):
        return heartbeat_module.Heartbeat(self.config, self.sender.link, self.collector, self.sender,
                                          lambda: format_utc(self.clock or datetime.now(timezone.utc)))

    def state(self):
        status, data = self.call("GET", "/api/v1/agents")
        self.assertEqual(status, 200)
        return data["agents"][0]

    def test_content_and_dashboard(self):
        self.assertTrue(self.state()["silent"])
        self.collect(12)
        self.sender.step()
        self.log.cpu_s += 1000  # used by wevtutil: must be part of the figure
        self.assertTrue(self.heart.beat())
        beat = json.loads(self.relay.bodies[-1])
        self.assertGreater(beat["cpu_pct"], 1000)
        self.assertIsNone(first_error("heartbeat", beat))
        self.assertEqual({k: beat[k] for k in ("events_collected", "events_sent", "events_retried", "events_dropped", "gap_events", "spool_bytes", "chain_head", "config_sha256")},
                         {"events_collected": 12, "events_sent": 10, "events_retried": 0, "events_dropped": 0, "gap_events": 0,
                          "spool_bytes": sum(p.stat().st_size for p in self.spool.files()), "chain_head": self.spool.state.chain_head, "config_sha256": "ab" * 32})
        self.assertTrue(5 < beat["rss_mb"] < 2000, beat["rss_mb"])
        shown = self.state()
        self.assertEqual((shown["silent"], shown["agent_version"], shown["spool_bytes"], shown["gap_events"]), (False, "0.1.0", beat["spool_bytes"], 0))

    def test_losses_are_reported(self):
        self.spool.save([], replace(self.spool.state, unusable=2, gap_events=5))
        self.collect(10)
        path = self.spool.files()[0]
        path.write_bytes(path.read_bytes().replace(b"n4.test", b"nX.test"))
        self.relay.on_request = lambda data: None
        self.sender.step()
        self.relay.on_request = lambda data: data
        self.sender.step()
        self.spool.acknowledge(10, rejected=1)
        self.assertTrue(self.heart.beat())
        beat = json.loads(self.relay.bodies[-1])
        self.assertEqual([beat[k] for k in ("events_collected", "events_sent", "events_retried", "events_dropped", "gap_events")], [10, 8, 9, 3, 6])
        self.assertEqual((self.state()["gap_events"], self.state()["events_dropped"]), (6, 3))

    def test_silent_and_back(self):
        moment = [datetime.now(timezone.utc)]
        self.restart_server(now=lambda: moment[0])
        self.clock = moment[0]
        self.assertTrue(self.heart.beat())
        moment[0] += timedelta(seconds=119)
        self.assertFalse(self.state()["silent"])
        moment[0] += timedelta(seconds=2)
        self.assertTrue(self.state()["silent"])
        self.clock = moment[0]
        self.assertTrue(self.heart.beat())
        self.assertFalse(self.state()["silent"])

    def test_agent_that_cannot_read_the_log_looks_silent(self):
        stop = threading.Event()
        self.log.fail = 10**9
        self.collector.worked_at -= 61
        thread = threading.Thread(target=self.collector.run, args=(stop,))
        self.addCleanup(thread.join, 5)  # also after a failure, or the test program would not end
        self.addCleanup(stop.set)
        thread.start()
        time.sleep(0.1)
        self.assertFalse(self.heart.beat())
        self.assertEqual(self.relay.bodies, [])
        self.assertIn("does not collect", self.messages[-1])
        self.log.fail = 0
        time.sleep(0.2)
        self.assertTrue(self.heart.beat())
        self.assertEqual(self.messages[-1], "heartbeats work again")

    def test_refused_or_unreachable(self):
        self.relay.on_request = lambda data: None
        for _ in range(3):
            self.assertFalse(self.heart.beat())
        self.assertEqual(sum("no heartbeat: cannot reach" in m for m in self.messages), 1)
        self.relay.on_request = lambda data: data
        self.clock = datetime.now(timezone.utc) - timedelta(seconds=400)
        self.assertFalse(self.heart.beat())
        self.assertIn("Compare the clocks", self.messages[-1])
        self.clock = None
        self.assertTrue(self.heart.beat())
        self.clock = datetime.now(timezone.utc) - timedelta(seconds=60)
        self.assertFalse(self.heart.beat())
        self.assertIn("went back", self.messages[-1])
        self.clock = None
        self.heart.link = Link(self.config, "X" * 43, b"x" * 32)
        self.assertFalse(self.heart.beat())
        self.assertIn("401", self.messages[-1])
        self.assertNotIn("X" * 43, " ".join(self.messages))

    def test_goes_on_while_batches_are_stuck_and_after_a_bug(self):
        self.config = replace(self.config, heartbeat_interval_s=0.02)
        self.heart = self.new_heart()
        self.collect(10)
        self.relay.on_request = lambda data: None if b"/v1/events" in data else data
        stop = threading.Event()
        real, calls = heartbeat_module.rss_mb, itertools.count()
        with mock.patch.object(heartbeat_module, "rss_mb", side_effect=lambda: real() if next(calls) else 1 / 0):
            threads = [threading.Thread(target=x.run, args=(stop,)) for x in (self.sender, self.heart)]
            for t in threads:
                t.start()
            time.sleep(1)
            stop.set()
            for t in threads:
                t.join(10)
        self.assertIn("ZeroDivisionError", " ".join(self.messages))
        self.assertGreater(self.rows("SELECT COUNT(*) FROM heartbeats")[0][0], 3)
        self.assertEqual(self.stored(), [])

    def test_cpu(self):
        others = [0.0]
        meter = CpuMeter(lambda: others[0])
        end = time.process_time() + 0.3
        while time.process_time() < end:
            pass
        self.assertTrue(40 < meter.percent() < 140)
        time.sleep(0.3)
        self.assertLess(meter.percent(), 30)
        time.sleep(0.2)
        others[0] = 0.2  # a program that was started used this much
        self.assertTrue(50 < meter.percent() < 130)


class TestAnswers(unittest.TestCase):
    """A stand-in server that answers whatever the test says."""

    def setUp(self):
        case = self
        self.answers = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                status, data, headers = case.answers.pop(0)
                self.send_response(status)
                for k, v in {"Content-Length": str(len(data)), **headers}.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *_):
                pass
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        config = AgentConfig("win-vm-01", "x", "oldest", 0.01, 1000, self.folder, 5000, 10**9, "127.0.0.1", server.server_port,
                             self.folder, 0.01, 10, 900_000, 30, "ab" * 32)
        self.config, self.spool, log = config, Spool(self.folder, 5000, 10**9), FakeLog()
        self.addCleanup(self.spool.close)
        log.add(10)
        collector = Collector(config, log, self.spool)
        with self.assertLogs("agent"):
            collector.begin()
        collector.poll()
        self.sender = Sender(config, self.spool, Link(config, "T" * 43, b"k" * 32))

    def test_not_an_acceptance(self):
        good = {"status": "accepted", "batch_seq": 1, "accepted": 10, "duplicate_events": 0, "rejected": []}
        for status, data, headers in ((200, b"<html>hello", {}), (200, b"[]", {}), (200, json.dumps({**good, "batch_seq": 2}).encode(), {}),
                                      (200, json.dumps({**good, "status": "ok"}).encode(), {}), (200, b"[" * 100_000, {}), (204, b"", {}),
                                      (302, b"", {"Location": "http://127.0.0.1:1/"}), (500, b"x", {}), (503, b"{}", {"Retry-After": "7"}),
                                      (400, b'{"error":{"code":"schema_invalid"}}', {}), (400, b'{"error":{"code":"\\u001b[2J"}}', {}),
                                      (400, b'{"error":"stale_timestamp"}', {}), (429, b"{}", {"Retry-After": "99999999"}), (429, b"{}", {"Retry-After": "9999"})):
            with self.subTest(status=status, data=data[:40]), self.assertLogs("agent") as logged:
                self.sender._problem, self.sender._failures = "", 0
                self.answers = [(status, data, headers)]
                wait = self.sender.step()
                self.assertEqual((self.spool.state.sent_seq, self.spool.state.batch_seq), (0, 1))
                self.assertGreaterEqual(wait, 7 if status == 503 else 0.5)
                self.assertLessEqual(wait, 60)
                self.assertTrue(logged.output[0].isprintable())
        self.answers = [(200, json.dumps(good).encode(), {})]
        with self.assertLogs("agent"):
            self.sender.step()
        self.assertEqual(self.spool.state.sent_seq, 10)

    def test_rejected_events_are_recorded_and_not_sent_again(self):
        reply = {"status": "accepted", "batch_seq": 1, "accepted": 8, "duplicate_events": 0,
                 "rejected": [{"event_id": None, "reason": "schema_invalid"}, {"event_id": None, "reason": "bad_timestamp"}]}
        self.answers = [(200, json.dumps(reply).encode(), {})]
        with self.assertLogs("agent") as logged:
            self.sender.step()
        self.assertIn("did not take 2 events of batch 1", logged.output[0])
        self.assertEqual((self.spool.state.sent_seq, self.spool.state.rejected, self.sender.sent), (10, 2, 8))

    def test_an_internal_problem_does_not_end_sending(self):
        stop = threading.Event()
        with self.assertLogs("agent") as logged, mock.patch.object(self.sender, "step", side_effect=[KeyError("x"), KeyError("x")]) as step, \
                mock.patch.object(sender_module, "_RETRY_FIRST_S", 0.001):
            thread = threading.Thread(target=self.sender.run, args=(stop,))
            thread.start()
            time.sleep(0.2)
            stop.set()
            thread.join(5)
        self.assertGreater(step.call_count, 1)
        self.assertEqual(Counter("KeyError" in x for x in logged.output)[True], 1)

    def test_secrets(self):
        for token, key in ((None, "ab" * 32), ("short", "ab" * 32), ("T" * 40 + "\u0e17", "ab" * 32), ("T\r\nX: y" * 9, "ab" * 32), ("T" * 43, "AB" * 32), ("T" * 43, "ab")):
            with self.subTest(token=ascii(token)[:10], key=key[:4]):
                (self.folder / "agent.token").unlink(missing_ok=True)
                if token:
                    (self.folder / "agent.token").write_text(token, encoding="utf-8")
                (self.folder / "agent.key").write_text(key)
                with self.assertRaises(ConfigError) as e:
                    read_secrets(self.config)
                self.assertNotIn(key, str(e.exception))
        (self.folder / "agent.token").write_text("T" * 43 + "\n")
        (self.folder / "agent.key").write_text("ab" * 32 + "\n")
        self.assertEqual(read_secrets(self.config), ("T" * 43, b"\xab" * 32))


if __name__ == "__main__":
    unittest.main()
