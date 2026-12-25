"""G-1 sending, G-3: attack sessions go out only inside the lab, at the set rate, and are recorded.

Nothing here leaves this machine: the lab DNS server runs on 127.0.0.1, or the answers are made up.
Run: .venv/Scripts/python -m unittest tests.test_lab_send -v
"""
import contextlib
import io
import json
import socket
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import yaml

from lab import check_sim
from lab.dns_server import LabDns, Settings, ask
from server.config import ROOT
from sim import lab_send
from sim.plan import HELD_OUT, RATES, SHORT_IDS, ZONES, PlanError, make_plan, put_together
from sim.session_writer import SessionError, add_session, read_sessions

LAB = "192.168.150.10"


def plan(profile="P05", encoding="base32", kind="random", n=300, seed=7, zone=ZONES[0], split=None):
    return make_plan(profile, encoding, kind, n, seed, zone, split or ("test" if profile in HELD_OUT else "dev"))


class TestPlan(unittest.TestCase):
    def test_same_arguments_same_names_and_another_seed_other_names(self):
        self.assertEqual(plan(), plan())
        self.assertFalse({r.qname for r in plan().rows} & {r.qname for r in plan(seed=8).rows})

    def test_every_profile_and_encoding_can_be_put_together_again(self):
        for profile in SHORT_IDS:
            for encoding in ("base32", "hex", "base36"):
                with self.subTest(profile=profile, encoding=encoding):
                    p = plan(profile, encoding)
                    self.assertEqual(put_together(p, [r.qname for r in p.rows]), p.payload)
                    self.assertNotEqual(put_together(p, [r.qname for r in p.rows[1:]]), p.payload)

    def test_refusals(self):
        for change in ({"zone": "example.com"}, {"zone": "other.test"}, {"zone": "exfil-lab.test.example.com"},
                       {"encoding": "base64url"}, {"n": 0}, {"n": 20_001}, {"profile": "P03", "split": "dev"},
                       {"profile": "P05", "split": "test"}, {"profile": "P99"}):
            with self.subTest(change), self.assertRaises(ValueError):
                plan(**change)

    def test_a_repeated_name_is_refused(self):
        with mock.patch("sim.plan.make_payload", return_value=b"\0" * 100), self.assertRaises(PlanError):
            plan("P13")

    def test_zones_and_rates_are_the_decided_ones(self):
        lab = yaml.safe_load((ROOT / "configs" / "lab_dns.yaml").read_text(encoding="utf-8"))
        self.assertEqual(list(ZONES), lab["zones"])
        self.assertEqual(RATES, {"fast": 2, "medium": 0.2, "slow": 0.02, "low_and_slow": 0.002})


class TestSend(unittest.TestCase):
    def run_send(self, answer=lambda name: {LAB}, guard=lambda: None, jitter=0.2, rate=2.0, takes=0.0, p=None):
        self.now, self.at, self.log = 0.0, [], []

        def clock():
            return self.now

        def sleep(s):
            self.now += s

        def asked(name):
            self.at.append(self.now)
            self.now += takes(len(self.at)) if callable(takes) else takes
            return answer(name)
        return lab_send.send(p or plan(), rate, jitter, LAB, self.log.append, asked, guard, clock, sleep)

    def test_all_names_once_in_order_at_the_set_rate(self):
        p = plan("P01")
        for rate in RATES.values():
            result = self.run_send(rate=rate, p=p)
            self.assertEqual(result, (len(p.rows), len(p.rows), "complete"))
            self.assertEqual([e["qname"] for e in self.log], [r.qname for r in p.rows])
            gaps = [b - a for a, b in zip(self.at, self.at[1:])]
            self.assertTrue(all(0.8 / rate - 1e-6 <= g <= 1.2 / rate + 1e-6 for g in gaps))
            self.assertGreater(max(gaps) - min(gaps), 0.1 / rate)
            self.assertAlmostEqual(sum(gaps) / len(gaps), 1 / rate, delta=0.05 / rate)

    def test_slow_answers_do_not_slow_the_rate_and_a_delay_is_not_caught_up(self):
        self.run_send(jitter=0, takes=0.3)
        self.assertAlmostEqual(self.at[-1], (len(self.at) - 1) * 0.5)
        self.run_send(jitter=0, takes=lambda n: 10 if n == 3 else 0)
        gaps = [b - a for a, b in zip(self.at, self.at[1:])]
        self.assertLessEqual(sum(g < 0.5 - 1e-6 for g in gaps), 1)  # only the one that was already late

    def test_stops_at_an_answer_from_elsewhere(self):
        for wrong in ({"93.184.216.34"}, {LAB, "93.184.216.34"}):
            asked, _, ended = self.run_send(lambda name: wrong)
            self.assertEqual(asked, 1)
            self.assertIn("outside", ended)

    def test_stops_when_the_first_name_or_three_in_a_row_are_not_answered(self):
        self.assertEqual(self.run_send(lambda name: set())[0], 1)
        asked, answered, ended = self.run_send(lambda name: {LAB} if len(self.at) <= 2 else set())
        self.assertEqual((asked, answered), (5, 2))
        self.assertIn("does not answer", ended)
        self.assertEqual([e["answered"] for e in self.log], [True, True, False, False, False])
        asked, answered, ended = self.run_send(lambda name: set() if len(self.at) % 3 == 0 else {LAB})
        self.assertEqual(ended, "complete")
        self.assertLess(answered, asked)

    def test_looks_for_a_way_out_before_every_name(self):
        def guard():
            if len(self.at) == 4:
                raise lab_send.Stop("a route")
        asked, _, ended = self.run_send(guard=guard)
        self.assertEqual((asked, ended), (4, "stopped: a route"))

    def test_stopped_by_hand(self):
        def answer(name):
            if len(self.at) == 3:
                raise KeyboardInterrupt
            return {LAB}
        self.assertEqual(self.run_send(answer), (3, 2, "stopped by hand"))


class TestIsolation(unittest.TestCase):
    def check(self, routes, code=0):
        with mock.patch.object(lab_send, "own_address", routes.get), tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(lab_send.subprocess, "run", return_value=mock.Mock(returncode=code)) as run:
            lab_send.check_isolation(LAB, Path(tmp) / "a" / "x.json")
            return run.call_args.args[0]

    def test_starts_only_when_the_whole_check_passes(self):
        command = self.check({LAB: "192.168.150.20"})
        self.assertEqual(command[command.index("-LabIp") + 1], "192.168.150.20")
        self.assertEqual(command[command.index("-DnsIp") + 1], LAB)
        self.assertTrue(Path(command[command.index("-File") + 1]).is_file())
        for routes, code in (({LAB: "192.168.150.20"}, 1), ({}, 0), ({LAB: "a", "1.1.1.1": "a"}, 0), ({LAB: "a", "8.8.8.8": "a"}, 0)):
            with self.subTest(routes=routes, code=code), self.assertRaises(lab_send.Stop):
                self.check(routes, code)

    def test_own_address(self):
        self.assertEqual(lab_send.own_address("127.0.0.1"), "127.0.0.1")
        with mock.patch.object(lab_send.socket, "socket", side_effect=OSError):
            self.assertIsNone(lab_send.own_address("1.1.1.1"))

    def test_asks_windows_and_reads_the_answer(self):
        self.assertEqual(lab_send.ask_windows("localhost"), {"127.0.0.1"})
        with mock.patch.object(lab_send.socket, "getaddrinfo", side_effect=socket.gaierror):
            self.assertEqual(lab_send.ask_windows("a.exfil-lab.test"), set())


class TestSessions(unittest.TestCase):
    record = {"session_id": "atk-1", "kind": "attack", "scenario": "A1", "tool": "exfil_sim", "split": "dev", "agent_id": "win-vm-01",
              "process": {"pid": 1, "image_path": "x"}, "registered_domain": ZONES[0], "start_utc": "2026-01-01T00:00:00.000Z",
              "end_utc": "2026-01-01T00:00:01.000Z", "params": {}, "rate_class": "fast", "seed": 1}

    def test_only_adds(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "data" / "sessions.yaml"
            add_session(path, self.record)
            before = path.read_bytes().rstrip(b"\n")
            path.write_bytes(before)  # as an editor may leave it
            add_session(path, {**self.record, "session_id": "atk-2"})
            self.assertTrue(path.read_bytes().startswith(before + b"\n"))
            self.assertEqual([r["session_id"] for r in read_sessions(path)], ["atk-1", "atk-2"])
            self.assertEqual(read_sessions(path)[0], self.record)

    def test_refusals_leave_the_file_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sessions.yaml"
            add_session(path, self.record)
            before = path.read_bytes()
            for change in ({}, {"session_id": "b", "kind": "x"}, {"session_id": "b", "split": "train"},
                           {"session_id": "b", "end_utc": "2025-01-01T00:00:01.000Z"}):
                with self.subTest(change), self.assertRaises(SessionError):
                    add_session(path, {**self.record, **change})
            with self.assertRaises(SessionError):
                add_session(path, {k: v for k, v in self.record.items() if k != "process"} | {"session_id": "b"})
            self.assertEqual(path.read_bytes(), before)
            path.write_text("a: [", encoding="utf-8")
            with self.assertRaises(SessionError):
                add_session(path, {**self.record, "session_id": "b"})


class TestWholeSession(unittest.TestCase):
    """The sender, the real lab DNS server and the check on Kali."""
    arguments = ["--profile", "P07", "--seed", "3", "--bytes", "400"]

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "configs").mkdir()
        text = (ROOT / "configs" / "agent.example.yaml").read_text(encoding="utf-8")
        (self.root / "configs" / "agent.yaml").write_text(text, encoding="utf-8")
        self.dns = LabDns(Settings("127.0.0.1", 0, ZONES, LAB, "nxdomain", 60, self.root / "data" / "lab" / "dns"))
        thread = threading.Thread(target=self.dns.run)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(setattr, self.dns, "stopping", True)

    def main(self, *more, isolation=lambda ip, path: None, module=lab_send, **parts):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            if module is check_sim:
                code = check_sim.main([*self.arguments, *more], self.root)
            else:
                parts = {"ask": lambda n: set(ask("127.0.0.1", n, self.dns.port)[1]), "guard": lambda: None, "sleep": lambda s: None, **parts}
                code = lab_send.main([*self.arguments, "--rate", "fast", *more], self.root, isolation, **parts)
        return code, out.getvalue()

    def server_has(self, names):
        (self.root / "data" / "server").mkdir(parents=True, exist_ok=True)
        path = self.root / "data" / "server" / "server.db"
        path.unlink(missing_ok=True)
        db = sqlite3.connect(path)
        db.execute("CREATE TABLE events (registered_domain TEXT, body TEXT)")
        db.executemany("INSERT INTO events VALUES (?, ?)", [(ZONES[0], json.dumps({"dns": {"qname": n}, "process": {"name": "python.exe"}})) for n in names])
        db.commit()
        db.close()

    def test_sent_recorded_and_found_again(self):
        code, text = self.main()
        self.assertEqual(code, 0, text)
        [record] = read_sessions(self.root / "data" / "sessions.yaml")
        names = [json.loads(x)["qname"] for x in (self.root / "data" / "sim" / record["result"]["names_file"]).read_text().splitlines()]
        self.assertEqual(record["result"], {"ended": "complete", "names_planned": len(names), "names_asked": len(names),
                                            "names_answered": len(names), "names_file": record["result"]["names_file"]})
        self.assertEqual((record["rate_class"], record["params"]["rate_qps"], record["split"], record["agent_id"]), ("fast", 2.0, "dev", "win-vm-01"))
        self.assertLessEqual(record["start_utc"], record["end_utc"])
        self.server_has(names + ["ordinary.exfil-lab.test"])
        printed = text.split("lab.check_sim ")[1].split()
        self.assertEqual(self.main(module=check_sim)[0], 0)
        self.assertEqual(printed[:2], ["--profile", "P07"])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(check_sim.main(printed, self.root), 0)
        for wrong in (names[1:], names + names[:1], []):
            self.server_has(wrong)
            self.assertEqual(self.main(module=check_sim)[0], 1)
        self.server_has(names)
        log = self.dns.log_path
        self.dns.stopping = True
        lines = log.read_text(encoding="utf-8").splitlines(keepends=True)
        other = self.root / "log2"
        other.mkdir()
        (other / log.name).write_text("".join(lines[1:]), encoding="utf-8")
        code, text = self.main("--dns-log", str(other), module=check_sim)
        self.assertEqual(code, 1)
        self.assertIn("NOT complete", text)

    def test_nothing_is_sent_without_isolation_or_with_plan_or_twice(self):
        def refuse(ip, path):
            self.assertEqual(ip, LAB)
            raise lab_send.Stop("not isolated")
        self.assertEqual(self.main(isolation=refuse)[0], 2)
        self.assertEqual(self.main("--plan", isolation=refuse)[0], 0)
        self.assertEqual(self.dns.queries, 0)
        self.assertFalse((self.root / "data" / "sessions.yaml").exists())
        self.assertEqual(self.main()[0], 0)
        sent = self.dns.queries
        code, text = self.main("--rate", "slow")
        self.assertEqual(code, 2)
        self.assertIn("sent before", text)
        self.assertEqual(self.dns.queries, sent)

    def test_a_session_that_stops_is_recorded_as_stopped(self):
        code, _ = self.main(ask=lambda n: set())
        self.assertEqual(code, 1)
        [record] = read_sessions(self.root / "data" / "sessions.yaml")
        self.assertIn("stopped", record["result"]["ended"])
        self.assertEqual((record["result"]["names_asked"], record["result"]["names_answered"]), (1, 0))


if __name__ == "__main__":
    unittest.main()
