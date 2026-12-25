"""The VM check for the agent finds missing, doubled and wrongly attributed events.

Run: .venv/Scripts/python -m unittest tests.test_check_agent -v
"""
import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from lab import check_agent
from server.config import ROOT


class TestCheck(unittest.TestCase):
    def run_check(self, record, *options, started=True):
        """`record(number, name, program)` gives the events a made-up agent writes for one lookup."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "configs").mkdir()
            shutil.copy(ROOT / "configs" / "agent.example.yaml", root / "configs" / "agent.yaml")
            folder = root / "data" / "agent"
            folder.mkdir(parents=True)
            if started:
                (folder / "state.json").write_text("{}")
            asked = []

            def ask(name, program):
                asked.append(name)
                with open(folder / "spool-000000000001.jsonl", "a", encoding="ascii") as f:
                    for n, p in record(len(asked), name, program):
                        f.write(json.dumps({"event": {"dns": {"qname": n}, "process": p and {"name": p}}}) + "\n")
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                code = check_agent.main([*options, "--wait", "0"], root, ask)
            return code, out.getvalue(), asked

    def test_all_recorded(self):
        code, text, asked = self.run_check(lambda i, n, p: [(n, p.upper())])
        self.assertEqual((code, len(set(asked))), (0, 20), text)
        self.assertIn("PASS", text)

    def test_faults(self):
        for title, record in (("missing: 1 ", lambda i, n, p: [] if i == 7 else [(n, p)]),
                              ("more than once: 1 ", lambda i, n, p: [(n, p)] * (1 + (i == 7))),
                              ("wrong or unknown program: 1 ", lambda i, n, p: [(n, None if i == 7 else p)]),
                              ("wrong or unknown program: 1 ", lambda i, n, p: [(n, "x.exe" if i == 7 else p)])):
            with self.subTest(title):
                code, text, _ = self.run_check(record)
                self.assertEqual(code, 1)
                self.assertIn(title, text)

    def test_odd_names(self):
        code, text, asked = self.run_check(lambda i, n, p: [] if "\x01" in n else [(n, p)], "--odd")
        self.assertEqual((code, len(asked)), (0, len(check_agent.ODD)))
        self.assertTrue(text.isascii())
        self.assertRegex(text, r"control character +no event")
        self.assertRegex(text, r"Thai +'th-\w+-\\u0e17")
        self.assertRegex(text, r"dot at the end +'dot-\w+\.exfil-lab\.test\.'")
        self.assertEqual(text.count("no event"), 1)

    def test_agent_not_started(self):
        self.assertEqual(self.run_check(lambda *a: [], started=False)[0], 2)

    def test_only_the_lab_zone(self):
        for name in ("example.com", "a.test", "exfil-lab.test.com", "xexfil-lab.test"):
            with self.subTest(name), self.assertRaises(ValueError):
                check_agent.look_up(name, "PING.EXE")


if __name__ == "__main__":
    unittest.main()
