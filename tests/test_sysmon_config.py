"""lab/sysmon/set_config.ps1 with a pretended Sysmon and event log. The real one runs only on the Windows VM."""

import os
import shutil
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FAKES = r"""
function whoami { if ($env:T_ADMIN) { 'Label S-1-16-12288' } else { 'Label S-1-16-8192' } }
function Get-CimInstance { [pscustomobject]@{ Name = 'Sysmon64'; State = $env:T_STATE; PathName = $env:T_EXE } }
function Start-Sleep { }
function cmd { }
function Resolve-DnsName { }
function wevtutil { Add-Content $env:T_LOG "$args"; $global:LASTEXITCODE = 0 }
function New-Fake($Id, $Pairs) {
  $data = ($Pairs.GetEnumerator() | ForEach-Object { "<Data Name='$($_.Key)'>$($_.Value)</Data>" }) -join ''
  $e = [pscustomobject]@{ Id = $Id; Text = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>$Id</EventID></System><EventData>$data</EventData></Event>" }
  $e | Add-Member ScriptMethod ToXml { $this.Text } -PassThru }
function Get-WinEvent($ListLog, $FilterHashtable) {
  if ($ListLog) { return [pscustomobject]@{ MaximumSizeInBytes = [long]$env:T_SIZE } }
  $n = 'C:\Windows\System32\nslookup.exe'
  if ($env:T_HAS -match 'started') { New-Fake 1 @{ Image = $n; CommandLine = 'nslookup sample-direct.example.com'; ProcessGuid = '{A}' } }
  if ($env:T_HAS -match 'direct') { New-Fake 3 @{ Image = $n; DestinationPort = '53'; ProcessGuid = $env:T_GUID } }
  if ($env:T_HAS -match 'lookup') { New-Fake 22 @{ QueryName = 'sample-windows.example.com' } } }
"""
SYSMON = """@echo off
if "%1"=="-s" echo ^<manifest schemaversion="4.91" binaryversion="15.0"^>
if "%1"=="-c" if "%~2"=="" echo old settings
if "%1"=="-c" if not "%~2"=="" exit /b %T_REFUSE%
"""


@unittest.skipUnless(shutil.which("powershell"), "needs Windows PowerShell")
class TestSetConfig(unittest.TestCase):
    def run_script(self, tmp, **changes):
        (tmp / "sysmon.cmd").write_text(SYSMON)
        (tmp / "run.ps1").write_text(f"{FAKES}\n& '{ROOT / 'lab' / 'sysmon' / 'set_config.ps1'}' -Folder '{tmp / 'out'}'\nexit $LASTEXITCODE")
        settings = {"T_ADMIN": "1", "T_STATE": "Running", "T_EXE": str(tmp / "sysmon.cmd"), "T_LOG": str(tmp / "log.txt"), "T_SIZE": "67108864",
                    "T_HAS": "started direct lookup", "T_GUID": "{A}", "T_REFUSE": "0", **changes}
        return subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(tmp / "run.ps1")],
                              capture_output=True, text=True, errors="replace", timeout=60, env={**os.environ, **settings})

    def test_settings_checks_and_sample(self):
        with tempfile.TemporaryDirectory() as name:
            tmp = Path(name)
            for change in ({"T_ADMIN": ""}, {"T_STATE": "Stopped"}):
                with self.subTest(change):
                    self.assertNotEqual(self.run_script(tmp, **change).returncode, 0)
                    self.assertFalse((tmp / "out").exists())
            done = self.run_script(tmp)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertEqual(done.stdout.count("PASS"), 4)
            config = ET.parse(tmp / "out" / "sysmon-config.xml").getroot()
            self.assertEqual(config.get("schemaversion"), "4.91")
            rules = {r.tag: (r.get("onmatch"), [(c.tag, c.get("condition"), c.text) for c in r]) for r in config[0]}
            self.assertEqual(rules, {"ProcessCreate": ("exclude", []), "DnsQuery": ("exclude", []),
                                     "NetworkConnect": ("include", [("DestinationPort", "is", "53")])})
            self.assertIn("old settings", (tmp / "out" / "before.txt").read_text(encoding="utf-8-sig"))
            self.assertIn("/ms:1073741824", (tmp / "log.txt").read_text())
            self.assertEqual(len(ET.fromstring((tmp / "out" / "sample.xml").read_text(encoding="utf-8-sig"))), 3)
            (tmp / "log.txt").unlink()
            self.assertEqual(self.run_script(tmp, T_SIZE="2147483648").returncode, 0)
            self.assertFalse((tmp / "log.txt").exists())  # a larger log stays as it is

    def test_says_what_is_missing(self):
        with tempfile.TemporaryDirectory() as name:
            for change, failed in (({"T_HAS": "direct lookup"}, 2), ({"T_HAS": "started lookup"}, 2), ({"T_HAS": "started direct"}, 1), ({"T_GUID": "{B}"}, 1)):
                with self.subTest(change):
                    done = self.run_script(Path(name), **change)
                    self.assertEqual((done.returncode, done.stdout.count("FAIL")), (1, failed), done.stderr)
            self.assertNotEqual(self.run_script(Path(name), T_REFUSE="5").returncode, 0)


if __name__ == "__main__":
    unittest.main()
