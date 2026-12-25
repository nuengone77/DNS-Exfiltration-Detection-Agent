"""AG-2: Sysmon XML to contract events, and collecting without loss or duplicates.

The Windows log is replaced by FakeLog, which copies how wevtutil was seen to behave with bookmarks.
Run: .venv/Scripts/python -m unittest tests.test_agent -v
"""
import hashlib
import json
import logging
import os
import random
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock
from xml.sax.saxutils import escape

import yaml

from agent import spool as spool_module
from agent.collector import Collector
from agent.config import AgentConfig, ConfigError, load_config
from agent.reader import ReadError, WevtutilReader
from agent.spool import NO_HASH, Spool, SpoolFull, verify
from agent.sysmon import Record, Unusable, hide_user, split_records, to_event
from common.schema import first_error
from server.config import ROOT

GUID = "{86011b5d-a9f0-6b2a-2601-000000000e00}"


def sysmon_xml(record=1, qname="a.exfil-lab.test", created="2026-12-22T16:48:49.5795647Z", event_id=22, **changes):
    """Same fields and order as the events of the lab VM (Sysmon event version 5), with made-up values."""
    data = {"RuleName": "-", "UtcTime": "2026-12-22 16:48:48.128", "ProcessGuid": GUID, "ProcessId": "9484", "QueryName": qname,
            "QueryStatus": "0", "QueryResults": "::ffff:192.168.150.10;", "Image": r"C:\Windows\System32\PING.EXE",
            "User": r"SECRETHOST\secretuser", **changes}
    fields = "".join(f"<Data Name='{k}'>{v if k == 'raw' else escape(v)}</Data>" for k, v in data.items() if v is not None)
    return ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon'/>"
            f"<EventID>{event_id}</EventID><Version>5</Version><TimeCreated SystemTime='{created}'/><EventRecordID>{record}</EventRecordID>"
            "<Correlation/><Execution ProcessID='4420' ThreadID='12720'/><Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
            f"<Computer>SECRETHOST</Computer><Security UserID='S-1-5-18'/></System><EventData>{fields}</EventData></Event>")


class TestEvent(unittest.TestCase):
    def test_mapping(self):
        event = to_event(sysmon_xml(qname="AbC.exfil-lab.test."), "win-vm-01", 7)
        self.assertIsNone(first_error("event", event))
        self.assertRegex(event.pop("event_id"), "^[0-9a-f-]{36}$")
        self.assertEqual(event, {
            "schema_version": "2.0", "agent_id": "win-vm-01", "seq": 7, "ts_utc": "2026-12-22T16:48:48.128Z", "source": "sysmon_eid22",
            "dns": {"qname": "AbC.exfil-lab.test.", "qtype": None, "status": "0"},
            "process": {"pid": 9484, "guid": GUID, "image_path": r"C:\Windows\System32\PING.EXE", "name": "PING.EXE", "sha256": None},
            "pf": {"decision": "pass", "rule": None}})

    def test_answer_user_and_computer_are_dropped(self):
        xml = sysmon_xml(QueryResults="type: 5 SECRETANSWER;", Image=r"C:\Users\secretuser\AppData\x.exe", CommandLine="SECRETARG")
        self.assertNotIn("secret", json.dumps(to_event(xml, "win-vm-01", 1)).lower())

    def test_unknown_process(self):
        for changes in ({"Image": "<unknown process>"}, {"Image": "-"}, {"Image": None}, {"ProcessId": "x"}, {"ProcessId": "4294967296"}):
            with self.subTest(changes):
                event = to_event(sysmon_xml(**changes), "win-vm-01", 1)
                self.assertIsNone(event["process"])
                self.assertIsNone(first_error("event", event))

    def test_user_names_in_paths(self):
        for path, expected in ((r"C:\Users\bob\a.exe", r"C:\Users\<USER>\a.exe"), (r"c:\USERS\Bob Smith\x\a.exe", r"c:\USERS\<USER>\x\a.exe"),
                               (r"\Device\HarddiskVolume3\Users\bob\a.exe", r"\Device\HarddiskVolume3\Users\<USER>\a.exe"),
                               (r"\\?\C:\Users\BOB~1\a.exe", r"\\?\C:\Users\<USER>\a.exe"), (r"D:\work\Bob\bob.exe", r"D:\work\<USER>\bob.exe"),
                               (r"C:\Users\Public\Documents\a.exe", r"C:\Users\Public\Documents\a.exe"),
                               (r"C:\Users\PublicX\a.exe", r"C:\Users\<USER>\a.exe"), (r"C:\Windows\a.exe", r"C:\Windows\a.exe")):
            with self.subTest(path):
                self.assertEqual(hide_user(path, r"PC\bob"), expected)
        self.assertEqual(hide_user(r"C:\System\a.exe", r"NT AUTHORITY\SYSTEM"), r"C:\System\a.exe")

    def test_strange_names_do_not_break_or_leave_the_contract(self):
        for name, seen in (("a&#x1;b.test", "a\ufffdb.test"), ("a\x02b.test", "a\ufffdb.test"), ("&#xD83D;.test", "\ufffd.test"),
                           ("&#3607;.test", "\u0e17.test"), ("&lt;/Event&gt;.test", "</Event>.test"), ("&#99999999999;.t", "\ufffd.t")):
            with self.subTest(ascii(name)):
                xml = sysmon_xml(qname="NAME").replace("NAME", name)
                record, = split_records(xml)
                event = to_event(record.xml, "win-vm-01", 1)
                self.assertEqual(event["dns"]["qname"], seen)
                self.assertIsNone(first_error("event", event))
        long = to_event(sysmon_xml(qname="a" * 253, Image="C:\\" + "x\\" * 900 + "n" * 300, QueryStatus="9" * 50), "win-vm-01", 1)
        self.assertIsNone(first_error("event", long))
        self.assertEqual(long["process"]["name"], "n" * 255)

    def test_unusable(self):
        for xml in (sysmon_xml(qname="a" * 254), sysmon_xml(qname=""), sysmon_xml(UtcTime="-"), sysmon_xml(UtcTime=None),
                    sysmon_xml(event_id=1), "<Event><EventRecordID>1", sysmon_xml().replace("<System>", "<Syst>")):
            with self.subTest(xml[:20]), self.assertRaises(Unusable):
                to_event(xml, "win-vm-01", 1)

    def test_split(self):
        self.assertEqual([(r.id, r.created[-4:]) for r in split_records(sysmon_xml(5) + "\r\n" + sysmon_xml(9))], [(5, "647Z"), (9, "647Z")])
        self.assertEqual(split_records(""), [])
        with self.assertRaises(ValueError):
            split_records("<Event></Event>")


class FakeLog:
    """Bookmark behaviour as measured: a missing number means the next higher one; beyond the end means nothing."""

    def __init__(self):
        self.records, self.number, self.serial, self.fail, self.cpu_s = [], 0, 0, 0, 0.0

    def add(self, count=1, **changes):
        for _ in range(count):
            self.number += random.choice((1, 1, 3))  # other event types in between
            self.serial += 1
            created = f"2026-12-22T00:00:00.{self.serial:07d}Z"
            self.records.append(Record(self.number, created, sysmon_xml(self.number, f"n{self.serial}.test", created, **changes)))

    def clear(self):
        self.records, self.number = [], 0

    def after(self, record_id, limit):
        if self.fail:
            self.fail -= 1
            raise ReadError("made up")
        return [r for r in self.records if r.id > record_id][:limit]

    def newest(self):
        return self.records[-1] if self.records else None


class CollectCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.config = AgentConfig("win-vm-01", "x", "oldest", 0.01, 1000, self.folder, 5000, 10**9,
                                  "127.0.0.1", 1, self.folder, 0.01, 500, 900_000, 30, "0" * 64)
        self.log = FakeLog()
        logging.getLogger("agent").addHandler(logging.NullHandler())
        logging.getLogger("agent").propagate = False
        self.addCleanup(setattr, logging.getLogger("agent"), "propagate", True)
        self.agent = None
        self.addCleanup(self.stop)

    def stop(self):
        if self.agent:
            self.agent.spool.close()
            self.agent = None

    def start(self, **changes):
        self.stop()
        config = replace(self.config, **changes)
        self.agent = Collector(config, self.log, Spool(self.folder, config.spool_file_max_bytes, config.spool_max_bytes))
        self.agent.begin()
        return self.agent

    def events(self):
        return [json.loads(x)["event"] for p in sorted(self.folder.glob("spool-*.jsonl")) for x in p.read_text("ascii").splitlines()]

    def check(self, first, last):
        """Exactly these names, once each, in order, numbered without a gap."""
        events = self.events()
        self.assertEqual([e["dns"]["qname"] for e in events], [f"n{i}.test" for i in range(first, last + 1)])
        self.assertEqual([e["seq"] for e in events], list(range(1, len(events) + 1)))
        self.assertEqual(len({e["event_id"] for e in events}), len(events))


class TestCollect(CollectCase):
    def test_start_now_or_oldest(self):
        self.log.add(5)
        self.start(start_from="now").poll()
        self.log.add(3)
        self.agent.poll()
        self.check(6, 8)
        self.start(start_from="oldest").poll()  # only for the first start
        self.check(6, 8)

    def test_start_now_with_an_empty_log(self):
        self.start(start_from="now").poll()
        self.log.add(2)
        self.agent.poll()
        self.check(1, 2)

    def test_restarts_and_files(self):
        for _ in range(6):
            self.log.add(20)
            self.start().poll()
            self.assertEqual(self.agent.poll(), 0)
        self.check(1, 120)
        self.assertGreater(len(self.agent.spool.files()), 3)

    def test_backlog_is_limited_per_poll(self):
        self.log.add(1300)
        self.start()
        self.assertEqual([self.agent.poll() for _ in range(3)], [1000, 300, 0])
        self.check(1, 1300)

    def test_log_cleared(self):
        self.log.add(30)
        self.start().poll()
        self.log.clear()
        self.assertEqual(self.agent.poll(), 0)
        self.log.add(10)
        self.agent.poll()
        self.log.clear()
        self.log.add(60)  # more than before: the old number exists again, as another event
        self.start().poll()
        self.check(1, 100)
        self.assertEqual(self.agent.spool.state.breaks, 2)

    def test_same_number_is_another_event_after_clearing(self):
        self.log.add(30)
        self.start().poll()
        number = self.agent.spool.state.record_id
        self.log.clear()
        with mock.patch.object(random, "choice", return_value=1):
            self.log.add(number + 5)
        self.agent.poll()
        self.check(1, 30 + number + 5)

    def test_log_overwritten(self):
        self.log.add(30)
        self.start().poll()
        last = self.agent.spool.state.record_id
        self.log.add(30)
        del self.log.records[:45]
        self.agent.poll()
        self.assertEqual([e["dns"]["qname"] for e in self.events()][30:], [f"n{i}.test" for i in range(46, 61)])
        self.assertEqual(self.agent.spool.state.breaks, 1)
        lost = self.log.records[0].id - last - 1
        self.assertGreaterEqual(lost, 15)  # an upper limit: other entries have numbers too
        self.assertEqual(self.agent.spool.state.gap_events, lost)

    def test_one_wrong_answer_does_not_collect_everything_again(self):
        self.log.add(30)
        self.start().poll()
        real, answers = self.log.after, [[]]
        self.log.after = lambda *a: answers.pop() if answers else real(*a)
        self.log.add(2)
        self.agent.poll()
        self.check(1, 32)

    def test_unusable_event_is_counted_and_passed(self):
        self.log.add(2)
        self.log.add(1, UtcTime="-")
        self.log.add(1)
        with self.assertLogs("agent", "WARNING"):
            self.assertEqual(self.start().poll(), 3)
        self.assertEqual([(e["seq"], e["dns"]["qname"]) for e in self.events()], [(1, "n1.test"), (2, "n2.test"), (3, "n4.test")])
        self.assertEqual(self.agent.spool.state.unusable, 1)

    def test_read_errors_are_retried(self):
        self.start()
        self.log.add(5)
        self.log.fail = 3
        stop = threading.Event()
        thread = threading.Thread(target=self.agent.run, args=(stop,))
        with self.assertLogs("agent") as logged:
            thread.start()
            end = time.time() + 5
            while time.time() < end and not any("working again" in x for x in logged.output):
                time.sleep(0.01)
            stop.set()
            thread.join(5)
        self.check(1, 5)
        self.assertEqual(len(logged.output), 2)  # the start and the end of the problem, not every try


class Crash(BaseException):
    pass


class TestCrash(CollectCase):
    def crash(self, where):
        """Stop the program for good at one of its disk operations."""
        def boom(*a, **k):
            raise Crash
        with mock.patch.object(spool_module.os, where, boom), self.assertRaises(Crash):
            self.agent.poll()

    def test_at_every_disk_step(self):
        self.log.add(3)
        self.start().poll()
        for where in ("fsync", "replace"):
            for _ in range(3):
                self.log.add(4)
                self.crash(where)
                self.start().poll()
        self.check(1, 27)
        self.assertEqual(verify(self.folder), [])

    def test_half_written_line(self):
        self.log.add(12)
        self.start().poll()
        self.stop()
        last = sorted(self.folder.glob("spool-*.jsonl"))[-1]
        whole = last.read_bytes()
        state = (self.folder / "state.json").read_bytes()
        lines = whole.count(b"\n")
        for cut in (1, 50, len(whole.splitlines()[-1]), len(whole.splitlines()[-1]) + 1, len(whole)):
            with self.subTest(cut):
                last.write_bytes(whole[:-cut])
                (self.folder / "state.json").unlink()  # as if it had never been written
                self.start().poll()
                self.check(1, 12)
                self.stop()
                for p in sorted(self.folder.glob("spool-*.jsonl")):
                    if p.name > last.name:
                        p.unlink()
        self.assertGreater(lines, 0)
        self.assertTrue(state)

    def test_disk_full(self):
        self.log.add(5)
        self.start().poll()
        self.log.add(5)
        with mock.patch.object(spool_module.os, "fsync", side_effect=OSError(28, "full")), self.assertRaises(OSError):
            self.agent.poll()
        self.check(1, 5)
        self.agent.poll()
        self.check(1, 10)

    def test_state_cannot_be_written(self):
        self.start()
        with mock.patch.object(spool_module.os, "replace", side_effect=PermissionError):
            self.log.add(5)
            self.agent.poll()
        self.start().poll()
        self.check(1, 5)

    def test_spool_files_gone(self):
        self.log.add(5)
        self.start().poll()
        self.stop()
        for p in self.folder.glob("spool-*.jsonl"):
            p.unlink()
        self.log.add(1)
        self.start().poll()
        self.assertEqual([(e["seq"], e["dns"]["qname"]) for e in self.events()], [(6, "n6.test")])
        self.assertEqual(self.agent.spool.state.gap_events, 5)
        self.start()
        self.assertEqual(self.agent.spool.state.gap_events, 5)  # not counted again

    def test_damaged_files_stop_the_agent(self):
        self.log.add(5)
        self.start().poll()
        self.stop()
        with open(sorted(self.folder.glob("spool-*.jsonl"))[-1], "ab") as f:
            f.write(b"garbage\n")
        with self.assertRaisesRegex(ConfigError, "damaged"):
            self.start()

    def test_only_one_agent(self):
        self.start()
        with self.assertRaisesRegex(ConfigError, "already"):
            Spool(self.folder, 1000, 10**9)


class TestChain(CollectCase):
    def setUp(self):
        super().setUp()
        self.start()
        for _ in range(4):
            self.log.add(10)
            self.agent.poll()
        self.files = self.agent.spool.files()
        self.assertGreater(len(self.files), 3)

    def test_untouched(self):
        self.assertEqual(verify(self.folder), [])
        self.log.add(20)
        self.start().poll()
        self.assertEqual((verify(self.folder), self.agent.spool.problems), ([], []))
        first = json.loads(self.files[0].read_text().splitlines()[0])
        self.assertEqual(first["prev_hash"], NO_HASH)
        self.assertRegex(self.agent.spool.state.chain_head, "^[0-9a-f]{64}$")

    def damage(self, path, change):
        """Returns what verify() says after changing the list of lines of one file."""
        before = path.read_bytes()
        lines = before.splitlines(keepends=True)
        change(lines)
        path.write_bytes(b"".join(lines))
        found = verify(self.folder)
        path.write_bytes(before)
        self.assertEqual(verify(self.folder), [])
        return found

    def test_every_kind_of_change_is_found(self):
        def edit(lines):
            lines[2] = lines[2].replace(b".test", b".best")
        middle, last = self.files[1], self.files[-1]
        for name, path, change, expected in (
                ("edited", middle, edit, "line 3: changed"),
                ("removed", middle, lambda x: x.pop(2), "line 3: does not follow"),
                ("added", middle, lambda x: x.insert(2, x[1]), "line 3: does not follow"),
                ("swapped", middle, lambda x: x.insert(2, x.pop(3)), "line 3: does not follow"),
                ("garbage", middle, lambda x: x.insert(2, b"garbage\n"), "line 3: changed"),
                ("spaces", middle, lambda x: x.append(x.pop().replace(b"\n", b" \n")), "changed"),
                ("first removed", self.files[0], lambda x: x.pop(0), "line 1: does not follow"),
                ("end removed", last, lambda x: x.pop(), "the end is not as it was"),
                ("all of the last file", last, lambda x: x.clear(), "the end is not as it was")):
            with self.subTest(name):
                found = self.damage(path, change)
                self.assertTrue(found and expected in found[0], found)

    def test_removed_file(self):
        self.stop()
        for path in (self.files[0], self.files[1], self.files[-1]):
            with self.subTest(path.name):
                before = path.read_bytes()
                path.unlink()
                self.assertTrue(verify(self.folder))
                path.write_bytes(before)

    def test_new_chain_shows_only_against_a_known_head(self):
        """The limit named in the contract: with write access everything can be computed again, except what was sent."""
        import hashlib
        known, head = self.agent.spool.state.chain_head, NO_HASH
        for path in self.files:
            out = b""
            for line in path.read_text().splitlines():
                entry = json.loads(line.replace("n7.test", "forged.test"))
                del entry["hash"]
                body = json.dumps({**entry, "prev_hash": head}, separators=(",", ":")).encode()[:-1]
                head = hashlib.sha256(body).hexdigest()
                out += body + b',"hash":"' + head.encode() + b'"}\n'
            path.write_bytes(out)
        self.assertEqual(len(verify(self.folder)), 1)  # state.json still knows
        state = json.loads((self.folder / "state.json").read_text())
        (self.folder / "state.json").write_text(json.dumps({**state, "chain_head": head}))
        self.assertEqual(verify(self.folder), [])
        self.assertNotEqual(head, known)  # and the server has this one

    def test_agent_reports_and_continues(self):
        self.stop()
        text = self.files[1].read_bytes()
        self.files[1].write_bytes(text.replace(b"n12.test", b"n99.test"))
        self.log.add(3)
        self.start().poll()
        self.assertEqual(len(self.agent.spool.problems), 1)
        self.assertEqual(self.agent.spool.state.seq, 43)
        self.assertEqual(len(verify(self.folder)), 1)  # still visible later

    def test_removed_end_stays_visible(self):
        self.stop()
        path = self.files[-1]
        lines = path.read_bytes().splitlines(keepends=True)
        path.write_bytes(b"".join(lines[:-1]))
        self.start().spool.acknowledge(0)  # saves the state
        self.log.add(3)  # started twice, counted once
        self.start().poll()
        self.assertEqual((self.agent.spool.state.gap_events, self.agent.spool.state.seq), (1, 43))
        self.assertIn("does not follow", verify(self.folder)[0])

    def test_older_version(self):
        self.stop()
        for path in self.files:
            path.write_text("".join(json.dumps({k: v for k, v in json.loads(x).items() if "hash" not in k}) + "\n" for x in path.read_text().splitlines()))
        with self.assertRaisesRegex(ConfigError, "older version"):
            self.start()


class TestSize(CollectCase):
    LIMIT = 40_000

    def fill(self):
        """Collect until the spool refuses. Returns how many events it took."""
        for _ in range(100):
            self.log.add(5)
            try:
                self.agent.poll()
            except SpoolFull:
                return self.agent.spool.state.seq
        self.fail("the spool took everything")

    def test_unsent_events_are_never_deleted(self):
        self.start(spool_max_bytes=self.LIMIT)
        taken = self.fill()
        self.assertGreater(taken, 30)
        self.assertLessEqual(self.agent.spool.bytes_used(), self.LIMIT)
        self.log.add(50)
        for _ in range(3):
            with self.assertRaises(SpoolFull):
                self.agent.poll()
        self.check(1, taken)
        self.agent.spool.acknowledge(taken)  # the server is back
        self.agent.config = replace(self.agent.config, max_events_per_poll=5)
        while self.agent.poll():
            self.agent.spool.acknowledge(self.agent.spool.state.seq)
        events = self.events()
        self.assertEqual(events[-1]["dns"]["qname"], f"n{self.log.serial}.test")  # everything that waited was collected
        self.assertEqual(events[-1]["seq"], self.log.serial)
        self.assertEqual([e["seq"] for e in events], list(range(events[0]["seq"], self.log.serial + 1)))
        self.assertGreater(events[0]["seq"], 1)
        self.assertLessEqual(self.agent.spool.bytes_used(), self.LIMIT)
        self.assertEqual((self.agent.spool.state.gap_events, verify(self.folder)), (0, []))
        self.start(spool_max_bytes=self.LIMIT)
        self.assertEqual(self.agent.spool.problems, [])

    def test_only_whole_sent_files_are_deleted(self):
        self.start(spool_max_bytes=self.LIMIT)
        self.fill()
        second = int(self.agent.spool.files()[1].stem[6:])
        self.agent.spool.acknowledge(second - 2)  # one event of the first file is still waiting
        with self.assertRaises(SpoolFull):
            self.agent.poll()
        self.agent.spool.acknowledge(second - 1)
        self.agent.poll()
        self.assertEqual(self.events()[0]["seq"], second)
        self.assertEqual(verify(self.folder), [])

    def test_crash_while_deleting(self):
        self.start(spool_max_bytes=self.LIMIT)
        self.fill()
        self.agent.spool.acknowledge(self.agent.spool.state.seq)
        with mock.patch.object(Path, "unlink", side_effect=Crash), self.assertRaises(Crash):
            self.agent.poll()
        self.assertEqual(verify(self.folder), [])
        self.start(spool_max_bytes=self.LIMIT)
        self.assertEqual(int(self.agent.spool.files()[0].stem[6:]), self.agent.spool.state.first_seq)  # finished
        self.assertGreater(self.agent.spool.state.first_seq, 1)
        self.agent.poll()
        self.assertEqual((self.agent.spool.problems, verify(self.folder)), ([], []))
        self.assertEqual(self.events()[-1]["seq"], self.log.serial)

    def test_acknowledge(self):
        self.log.add(5)
        self.start().poll()
        self.agent.spool.acknowledge(3)
        for wrong in (2, 6):
            with self.assertRaises(ValueError):
                self.agent.spool.acknowledge(wrong)
        self.start()
        self.assertEqual(self.agent.spool.state.sent_seq, 3)

    def test_sender_and_collector_at_the_same_time(self):
        self.log.add(3)
        self.start().poll()
        self.log.add(3)
        # The server answers while events are being read.
        with mock.patch("agent.collector.to_event", side_effect=lambda *a: (self.agent.spool.acknowledge(3), to_event(*a))[1]):
            self.agent.poll()
        self.assertEqual((self.agent.spool.state.sent_seq, self.agent.spool.state.seq), (3, 6))

    def test_full_is_reported_once(self):
        self.start(spool_max_bytes=3000)
        self.log.add(20)
        stop = threading.Event()
        with self.assertLogs("agent") as logged:
            thread = threading.Thread(target=self.agent.run, args=(stop,))
            thread.start()
            time.sleep(0.3)
            stop.set()
            thread.join(5)
        self.assertEqual(len(logged.output), 1)
        self.assertIn("full", logged.output[0])


class TestProgram(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.example = yaml.safe_load((ROOT / "configs" / "agent.example.yaml").read_text(encoding="utf-8"))

    def write(self, **changes):
        path = self.root / "agent.yaml"
        path.write_text(yaml.safe_dump({k: v for k, v in {**self.example, **changes}.items() if v is not None}), encoding="utf-8")
        return path

    def test_config(self):
        self.assertEqual(load_config(self.write(), self.root).spool_dir, self.root / "data" / "agent")
        for changes in ({"agent_id": "Win"}, {"agent_id": None}, {"token": "x"}, {"log_channel": "a' b"}, {"log_channel": "/x"}, {"start_from": "x"},
                        {"poll_interval_s": 0}, {"poll_interval_s": True}, {"max_events_per_poll": 1.5}, {"spool_file_max_bytes": 1}, {"spool_max_bytes": 25_000_000}, {"spool_dir": ""},
                        {"server_ip": "8.8.8.8"}, {"server_ip": "0.0.0.0"}, {"server_ip": "kali"}, {"server_ip": 5}, {"server_port": 0}, {"max_batch_events": 5001},
                        {"max_batch_bytes": 1000}, {"send_interval_s": 0}, {"secrets_dir": ""}, {"heartbeat_interval_s": 90}, {"config_sha256": "0" * 64}):
            with self.subTest(changes), self.assertRaises(ConfigError):
                load_config(self.write(**changes), self.root)
        self.assertEqual(load_config(self.write(server_ip=""), self.root).server_ip, "")
        path = self.write()
        self.assertEqual(load_config(path, self.root).config_sha256, hashlib.sha256(path.read_bytes()).hexdigest())

    def test_needs_only_pyyaml(self):
        code = "import sys, agent.__main__; print(*(m for m in ('jsonschema','referencing','fastapi','numpy','tldextract') if m in sys.modules))"
        self.assertEqual(subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip(), "")

    @unittest.skipUnless(os.name == "nt", "needs the Windows event log")
    def test_real_wevtutil(self):
        reader = WevtutilReader("System", self.root)  # every user may read it
        self.assertLessEqual(len(reader.after(0, 3)), 3)
        for _ in range(5):
            reader.newest()
        self.assertGreater(reader.cpu_s, 0)
        self.assertLess(reader.cpu_s, 5)
        with self.assertRaisesRegex(ReadError, "no such log"):
            WevtutilReader("No-Such-Log", self.root).newest()

    def test_wevtutil_that_hangs_is_ended(self):
        real, started = subprocess.Popen, []

        def slow(command, **options):
            started.append(real([sys.executable, "-c", "import time; time.sleep(20)"], **options))
            return started[-1]
        begin = time.monotonic()
        with mock.patch.object(subprocess, "Popen", slow), self.assertRaisesRegex(ReadError, "TimeoutExpired"):
            WevtutilReader("System", self.root, timeout_s=0.3).newest()
        self.assertLess(time.monotonic() - begin, 10)
        self.assertIsNotNone(started[0].poll())

    def test_size_while_files_are_removed(self):
        spool = Spool(self.root, 100_000, 1_000_000)
        self.addCleanup(spool.close)
        (self.root / "kept.jsonl").write_bytes(b"x" * 7)
        with mock.patch.object(Spool, "files", return_value=[self.root / "gone.jsonl", self.root / "kept.jsonl"]):
            self.assertEqual(spool.bytes_used(), 7)

    @unittest.skipUnless(os.name == "nt", "needs the Windows event log")
    def test_program_starts_and_stops(self):
        path = self.write(log_channel="System", spool_dir=str(self.root / "spool"), secrets_dir=str(self.root / "secrets"), server_ip="127.0.0.1", server_port=9)
        (self.root / "secrets").mkdir()
        refused = subprocess.run([sys.executable, "-m", "agent", "--config", str(path)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(refused.returncode, 2)
        self.assertIn("agent.token is missing", refused.stderr)
        (self.root / "secrets" / "agent.token").write_text("T" * 43)
        (self.root / "secrets" / "agent.key").write_text("ab" * 32)
        subprocess.run(["icacls", str(self.root / "secrets" / "agent.key"), "/grant", "*S-1-1-0:R"], capture_output=True, check=True)  # everyone
        with subprocess.Popen([sys.executable, "-m", "agent", "--config", str(path)], cwd=ROOT, stderr=subprocess.PIPE, text=True,
                              creationflags=subprocess.CREATE_NEW_PROCESS_GROUP) as p:
            for line in p.stderr:
                if "Ctrl+C to stop" in line:
                    break
            p.send_signal(signal.CTRL_BREAK_EVENT)
            rest = p.stderr.read()
        self.assertEqual(p.returncode, 0, rest)
        self.assertIn("stopped", rest)
        check = [sys.executable, "-m", "agent", "--config", str(path), "--verify"]
        self.assertEqual(subprocess.run(check, cwd=ROOT, capture_output=True).returncode, 0)
        state = self.root / "spool" / "state.json"
        state.write_text(state.read_text().replace('"seq": 0', '"seq": 5', 1))
        self.assertEqual(subprocess.run(check, cwd=ROOT, capture_output=True).returncode, 1)
        for private in ("spool/state.json", "secrets/agent.key", "secrets/agent.token"):
            rights = subprocess.run(["icacls", str(self.root / private)], capture_output=True, text=True, check=True).stdout
            self.assertEqual(rights.count(":("), 1, rights)


if __name__ == "__main__":
    unittest.main()
