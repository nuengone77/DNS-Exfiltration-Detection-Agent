"""Choosing the M2 limits and counting false alerts (docs/experiment_plan.md section 3). Made-up events only.

Run: .venv/Scripts/python -m unittest tests.test_eval_benign -v
"""
import contextlib
import dataclasses
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from detection.engine import load_detector
from eval import benign
from features.window import WindowStats
from server.config import ROOT

NS = "http://schemas.microsoft.com/win/2004/08/events/event"
START = datetime(2027, 1, 4, 2, 0, tzinfo=timezone.utc)  # 09:00 in Thailand
LONG = "abcdefghijklmnopqrstuvwxyz234567abcdefgh{:010d}"  # 50 characters


def xml(number, at, name):
    moment = f"{at:%Y-%m-%d %H:%M:%S}.{at.microsecond // 1000:03d}"
    data = {"UtcTime": moment, "ProcessId": "7", "QueryName": name, "QueryStatus": "0", "Image": r"C:\a\msedge.exe"}
    return (f"<Event xmlns='{NS}'><System><EventID>22</EventID><TimeCreated SystemTime='{at.isoformat()}'/><EventRecordID>{number}</EventRecordID></System>"
            f"<EventData>{''.join(f'<Data Name={chr(39)}{k}{chr(39)}>{v}</Data>' for k, v in data.items())}</EventData></Event>")


def windows(*pairs):
    return [WindowStats("a", "x.com", 600, i, v, f, None, False, False) for i, (v, f) in enumerate(pairs)]


class TestChoose(unittest.TestCase):
    def test_smallest_limits_within_the_budget(self):
        found = windows((400, 0), (799, 20), (800, 5), (900, 9), (1600, 10))
        self.assertEqual(benign.choose(found, 16), {
            "v_min": 1600, "v_within_budget": True, "alerts_by_v_min": {400: 5, 800: 3, 1600: 1, 3200: 0},
            "f_min": 5, "f_within_budget": True, "high_level_by_f_min": {5: 1, 10: 1, 20: 0}})
        self.assertEqual(benign.choose(found, 24)["v_min"], 800)  # exactly 3 in 24 hours is allowed
        self.assertEqual(benign.choose(found, 23.9)["v_min"], 1600)
        self.assertEqual(benign.choose([], 16)["v_min"], 400)

    def test_f_min_looks_only_at_windows_that_reach_v_min(self):
        found = windows(*[(1600, 9)] * 2, *[(3000, 12)] * 1, *[(100, 50)] * 9)
        got = benign.choose(found, 24)
        self.assertEqual((got["v_min"], got["f_min"], got["high_level_by_f_min"]), (400, 5, {5: 3, 10: 1, 20: 0}))
        self.assertEqual(benign.choose(found, 16)["high_level_by_f_min"], {5: 0, 10: 0, 20: 0})

    def test_nothing_fits_takes_the_largest_and_says_so(self):
        got = benign.choose(windows(*[(9000, 90)] * 5), 16)
        self.assertEqual((got["v_min"], got["v_within_budget"], got["f_min"], got["f_within_budget"]), (3200, False, 20, False))

    def test_rate(self):
        got = benign.rate(2, 16)
        self.assertEqual((got["count"], got["per_8h"]), (2, 1))
        self.assertAlmostEqual(got["low"], 0.2422 / 2, places=3)   # Poisson tables: 0.2422 to 7.2247
        self.assertAlmostEqual(got["high"], 7.2247 / 2, places=3)
        self.assertEqual(benign.rate(0, 16)["low"], 0)
        self.assertAlmostEqual(benign.rate(0, 16)["high"], 3.6889 / 2, places=3)


class TestFolder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.detector = load_detector(ROOT / "configs" / "detection.yaml", ROOT)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def folder(self, names, hours=16, start=START, title="dev", encoding="utf-16", sessions=None, step=1.0):
        folder = self.root / title
        folder.mkdir(exist_ok=True)
        text = "<Events>\r\n" + "\r\n".join(xml(i, start + timedelta(seconds=i * step), n) for i, n in enumerate(names, 1)) + "\r\n</Events>"
        (folder / "a.xml").write_text(text, encoding=encoding)
        (folder / "sessions.txt").write_text(sessions or f"start {start.isoformat()} dev\nend {(start + timedelta(hours=hours)).isoformat()} dev\n", encoding="ascii")
        return folder

    def main(self, *arguments, detector=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = benign.main(list(map(str, arguments)), self.root, detector or self.detector)
        return code, out.getvalue()

    def with_limits(self, **limits):
        d = load_detector(ROOT / "configs" / "detection.yaml", ROOT)
        d.window_config = dataclasses.replace(d.window_config, **limits)
        return d

    def test_reads_what_the_recording_script_writes(self):
        names = ["www.example.com", "ภาษา.example.com", "a.b.example.org"]
        for encoding in ("utf-16", "utf-8"):
            folder = self.folder(names, encoding=encoding)
            shutil.copy(folder / "a.xml", folder / "b.xml")  # overlapping exports
            events, _, about = benign.load(folder)
            self.assertEqual([e["dns"]["qname"] for e in events], names)
            self.assertEqual((about["hours"], about["events"], about["days"]), (16, 3, ["2027-01-04", "2027-01-05"]))

    def test_large_files_are_read_in_parts(self):
        folder = self.folder([f"n{i}.example.com" for i in range(12_000)])
        self.assertGreater((folder / "a.xml").stat().st_size, 8_000_000)
        self.assertEqual([n for n, _, _ in benign.read_xml(folder / "a.xml")], list(range(1, 12_001)))

    def test_refuses_a_folder_that_cannot_be_right(self):
        s = START.isoformat()
        later = (START + timedelta(hours=1)).isoformat()
        for title, names, sessions in (
                ("lab", ["a.exfil-lab.test"], None), ("lab dot", ["a.exfil-lab.TEST."], None),
                ("open", ["a.example.com"], f"start {s} dev\n"),
                ("twice", ["a.example.com"], f"start {s} d\nend {later} d\nstart {s} d\nend {later} d\n"),
                ("no export", ["a.example.com"], f"start {s} d\nend {later} d\nstart {later} d\nend {(START + timedelta(hours=2)).isoformat()} d\n")):
            with self.subTest(title), self.assertRaises(ValueError):
                benign.load(self.folder(names, title=title, sessions=sessions))
        folder = self.folder(["a.example.com"] * 3)
        text = (folder / "a.xml").read_text(encoding="utf-16")
        (folder / "a.xml").write_text(text[:-60], encoding="utf-16")
        with self.assertRaises(benign.BenignError):
            benign.load(folder)

    def test_events_outside_recordings_are_counted_not_used(self):
        end = (START + timedelta(seconds=2)).isoformat()
        _, _, about = benign.load(self.folder(["a.x.com", "b.x.com", "c.x.com"], sessions=f"start {START.isoformat()} d\nend {end} d\n"))
        self.assertEqual((about["events"], about["events_outside_recordings"]), (2, 1))

    def test_other_event_kinds_are_counted_not_scored(self):
        folder = self.folder(["a.x.com", "b.x.com"])
        text = "".join(xml(100 + i, START, "never.used.com").replace("<EventID>22<", f"<EventID>{kind}<") for i, kind in enumerate((1, 3, 3)))
        (folder / "more.xml").write_text(f"<Events>{text}</Events>", encoding="utf-8")
        events, _, about = benign.load(folder)
        self.assertEqual((len(events), about["events_unusable"], about["other_events"]), (2, 0, {"eid1": 1, "eid3": 2}))

    def test_choose_counts_the_alerts_the_server_would_raise(self):
        names = [LONG.format(i) + ".big.com" for i in range(40)] + ["same.small.com"] * 500  # 2000 characters, one name
        folder = self.folder(names)
        code, text = self.main("choose", "--folder", folder)
        self.assertEqual(code, 0, text)
        saved = json.loads((self.root / "results" / "benign_dev" / "m2_choice.json").read_text())
        self.assertEqual(saved["alerts_by_v_min"], {"400": 2, "800": 2, "1600": 2, "3200": 0})
        self.assertEqual(saved["v_min"], 400)
        events, _, _ = benign.load(folder)
        for v in (400, 800, 1600, 3200):
            alerts = benign.replay(events, self.with_limits(v_min=v))
            self.assertEqual(sum(a["kind"] == "window" for a in alerts), saved["alerts_by_v_min"][str(v)])
        code, text = self.main("choose", "--folder", folder)  # the choice is made once
        self.assertEqual(code, 2)
        self.assertNotIn("v_min", text)

    def test_choose_needs_enough_hours_and_a_rehearsal_saves_nothing(self):
        folder = self.folder(["a.example.com"], hours=15.9)
        self.assertEqual(self.main("choose", "--folder", folder)[0], 2)
        code, text = self.main("choose", "--rehearsal", "--folder", folder)
        self.assertEqual(code, 0)
        self.assertIn("nothing saved", text)
        self.assertFalse((self.root / "results").exists())

    def test_measure_once_with_the_chosen_limits_on_other_days(self):
        dev = self.folder(["a.example.com"])
        names = [LONG.format(i) + ".big.com" for i in range(40)] + ["www.example.com"] * 60
        same = self.folder(names, title="same day")
        test = self.folder(names, title="test", start=START + timedelta(days=3))
        result = self.root / "results" / "benign_test" / "false_alerts.json"
        good = self.with_limits(v_min=400, f_min=5)
        self.assertEqual(self.main("measure", "--folder", test, detector=good)[0], 2)  # nothing chosen yet
        self.assertEqual(self.main("choose", "--folder", dev)[0], 0)
        for folder, detector, extra in ((test, self.with_limits(v_min=800, f_min=5), ()), (test, self.with_limits(v_min=400, f_min=10), ()),
                                        (test, self.with_limits(v_min=400, f_min=5, high_enabled=True), ()),
                                        (same, good, ()), (test, good, ("--rehearsal",))):
            self.assertEqual(self.main("measure", "--folder", folder, *extra, detector=detector)[0], 2)
        self.assertFalse(result.exists())
        code, text = self.main("measure", "--folder", test, detector=good)
        self.assertEqual(code, 0, text)
        saved = json.loads(result.read_text())
        flagged = sum(v is not None and v.severity is not None for v in self.detector.judge(names))
        self.assertGreater(flagged, 0)
        self.assertEqual((saved["M1"]["count"], saved["M2"]["count"], saved["M1_or_M2"]["count"]), (flagged, 2, flagged + 2))
        self.assertAlmostEqual(saved["M1_share_of_events"], flagged / 100)
        self.assertEqual(self.main("measure", "--folder", test, detector=good)[0], 2)

    def test_an_allowlist_is_refused(self):
        d = load_detector(ROOT / "configs" / "detection.yaml", ROOT)
        d.allowlist = frozenset({"big.com"})
        self.assertEqual(self.main("choose", "--rehearsal", "--folder", self.folder(["a.example.com"]), detector=d)[0], 2)


FAKES = """
function Get-CimInstance($Class) {
  if ($Class -eq 'Win32_Process') { @([pscustomobject]@{ ProcessId = 1; CommandLine = $env:T_RUNS }) }
  else { [pscustomobject]@{ LastBootUpTime = (Get-Date).AddMinutes(-[int]$env:T_BOOT) } } }
function Get-Service { [pscustomobject]@{ Status = $env:T_SYSMON } }
function Get-ItemProperty { [pscustomobject]@{ BuiltInDnsClientEnabled = 0; DnsOverHttpsMode = $env:T_DOH } }
function Get-NetRoute { if ($env:T_ROUTE) { 'x' } }
function cmd { $global:LASTEXITCODE = [int]$env:T_EXPORT; Set-Content (($args[1] -split '"')[-2]) $args[1] }
function Get-WinEvent($FilterHashtable, $MaxEvents) { if ($env:T_EVENTS -split ',' -contains $FilterHashtable.Id) { 'x' } }
"""


@unittest.skipUnless(shutil.which("powershell"), "needs Windows PowerShell")
class TestRecordScript(unittest.TestCase):
    def run_script(self, folder, what, **changes):
        settings = {"T_RUNS": "explorer.exe", "T_BOOT": "5", "T_SYSMON": "Running", "T_DOH": "off", "T_ROUTE": "1", "T_EXPORT": "0", "T_EVENTS": "1,3,22", **changes}
        script = folder.parent / "run.ps1"
        script.write_text(f"{FAKES}\n& '{ROOT / 'lab' / 'benign' / 'record.ps1'}' -{what} -Set dev -Folder '{folder}'", encoding="utf-8")
        return subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)],
                              capture_output=True, text=True, errors="replace", timeout=60, env={**os.environ, **settings})

    def test_refusals_then_a_recording(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "dev"
            for change in ({"T_RUNS": "python -m agent"}, {"T_RUNS": "python.exe -m sim.lab_send --seed 1"}, {"T_SYSMON": "Stopped"},
                           {"T_DOH": "automatic"}, {"T_ROUTE": ""}, {"T_EVENTS": "22"}, {"T_EVENTS": "1,22"}, {"T_EVENTS": "3,22"}):
                with self.subTest(change):
                    self.assertNotEqual(self.run_script(folder, "Start", **change).returncode, 0)
                    self.assertFalse(folder.exists())
            self.assertNotEqual(self.run_script(folder, "Stop").returncode, 0)
            done = self.run_script(folder, "Start")
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertNotEqual(self.run_script(folder, "Start").returncode, 0)
            self.assertNotEqual(self.run_script(folder, "Stop", T_EXPORT="5").returncode, 0)
            done = self.run_script(folder, "Stop")
            self.assertEqual(done.returncode, 0, done.stderr)
            [export] = folder.glob("*.xml")
            for number in (1, 3, 22):
                self.assertIn(f"EventID={number}", export.read_text())
            [session] = benign.parse_sessions((folder / "sessions.txt").read_text(encoding="utf-8-sig"))
            self.assertAlmostEqual((session.end_utc - session.start_utc).total_seconds(), 300, delta=60)  # from the start of Windows
            self.assertEqual(self.run_script(folder, "Start", T_BOOT="90").returncode, 0)
            self.assertEqual(self.run_script(folder, "Stop").returncode, 0)
            second = benign.parse_sessions((folder / "sessions.txt").read_text(encoding="utf-8-sig"))[1]
            self.assertLess((second.end_utc - second.start_utc).total_seconds(), 60)


if __name__ == "__main__":
    unittest.main()
