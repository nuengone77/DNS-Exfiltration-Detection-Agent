"""O-3: the isolation checks pass only for an isolated machine; what cannot be checked fails.

The machine is replaced by made-up answers, so this shows the decisions, not that a real VM is isolated.
Run: .venv/Scripts/python -m unittest tests.test_isolation -v
"""
import contextlib
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from lab import check_isolation as kali
from server.config import ROOT

LAB = "192.168.56.10"


def addresses(*found):
    return json.dumps([{"ifname": "x", "addr_info": [{"local": a} for a in found]}])


class TestKali(unittest.TestCase):
    good = {"addr": addresses("127.0.0.1", "::1", LAB, "fe80::1"), "route4": "[]", "route6": "",
            "ss": f"udp UNCONN 0 0 {LAB}:53 0.0.0.0:*\ntcp LISTEN 0 9 {LAB}:8000 0.0.0.0:*\ntcp LISTEN 0 9 0.0.0.0:22 0.0.0.0:*\n",
            "routed": (), "reached": (), "resolved": [], "resolv": f"nameserver {LAB}\n",
            "lab": ("NOERROR", [LAB]), "real": ("NXDOMAIN", [])}

    def failed(self, **changes):
        s = {**self.good, **changes}

        def run(*command):
            key = "ss" if command[0] == "ss" else "addr" if command[-1] == "addr" else "route4" if "-4" in command else "route6"
            if s[key] is None:
                raise kali.CannotCheck("no such command")
            return s[key]

        def ask(server, name):
            if s["lab"] is None:
                raise TimeoutError
            return s["lab"] if name == kali.LAB_NAME else s["real"]
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()) as out, \
                mock.patch.multiple(kali, run=run, ask=ask, has_route=lambda a: a in s["routed"],
                                    can_connect=lambda a: a in s["reached"], resolve=lambda n: s["resolved"]), \
                mock.patch.object(kali.Path, "read_text", lambda *a, **k: s["resolv"]):
            code = kali.main(["--lab-ip", LAB], Path(tmp))
            with open(next(Path(tmp).rglob("kali_*.json")), encoding="utf-8") as f:
                saved = json.load(f)
        failed = [c["check"] for c in saved["checks"] if not c["passed"]]
        self.assertEqual(len(saved["checks"]), 8)
        self.assertEqual((code, saved["passed"], "do NOT run" in out.getvalue()), (1, False, True) if failed else (0, True, False))
        return failed

    def test_isolated(self):
        self.assertEqual(self.failed(), [])
        self.assertEqual(self.failed(real=("NOERROR", [LAB]), resolved=[LAB]), [])  # other_names: answer_ip

    def test_each_fault_is_found(self):
        for expected, changes in (
                ("only the lab address", {"addr": addresses("127.0.0.1", LAB, "192.168.200.5")}),
                ("only the lab address", {"addr": addresses("127.0.0.1")}),
                ("only the lab address", {"addr": None}),
                ("only the lab address", {"addr": "garbage"}),
                ("no default route", {"route4": '[{"dst":"default","gateway":"192.168.200.2"}]'}),
                ("no default route", {"route6": '[{"dst":"default","dev":"eth0"}]'}),
                ("no default route", {"route4": None}),
                ("no route to the internet", {"routed": ("8.8.8.8",)}),
                ("no route to the internet", {"routed": (kali.PROBE_V6,)}),
                ("no connection to the internet", {"reached": ("1.1.1.1",)}),
                ("only the lab dns is set", {"resolv": f"nameserver {LAB}\nnameserver 8.8.8.8\n"}),
                ("real names do not resolve", {"resolved": ["93.184.216.34"]}),
                ("lab dns answers lab names only", {"lab": None}),
                ("lab dns answers lab names only", {"lab": ("NXDOMAIN", [])}),
                ("lab dns answers lab names only", {"real": ("NOERROR", ["93.184.216.34"])}),
                ("lab dns answers lab names only", {"real": ("SERVFAIL", [])}),
                ("lab services are not on all addresses", {"ss": "udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:*\n"}),
                ("lab services are not on all addresses", {"ss": "tcp LISTEN 0 0 [::]:8000 [::]:*\n"}),
                ("lab services are not on all addresses", {"ss": "tcp LISTEN 0 0 *:8000 *:*\n"}),
                ("lab services are not on all addresses", {"ss": None})):
            with self.subTest(changes):
                self.assertEqual(self.failed(**changes), [expected])


# Functions win over cmdlets of the same name, so the script under test meets this made-up machine.
FAKES = r"""
function Get-NetIPAddress { '127.0.0.1','::1','192.168.56.20','fe80::5%3' + $extra | ForEach-Object { [pscustomobject]@{ IPAddress = $_; AddressState = 'Preferred' } } }
function Get-NetRoute { param($DestinationPrefix)
  if ($DestinationPrefix -eq '0.0.0.0/0' -and $gateway) { return [pscustomobject]@{ DestinationPrefix = '0.0.0.0/0'; NextHop = $gateway } }
  if ($DestinationPrefix) { if ($broken) { throw 'service is off' }
    Microsoft.PowerShell.Management\Get-Item 'C:\no-such-file-here' -ErrorAction Stop }
  [pscustomobject]@{ DestinationPrefix = '192.168.56.0/24'; NextHop = '0.0.0.0' }
  if ($via) { [pscustomobject]@{ DestinationPrefix = '8.0.0.0/8'; NextHop = $via } } }
function Get-DnsClientServerAddress { [pscustomobject]@{ ServerAddresses = $dns }; [pscustomobject]@{ ServerAddresses = @('fec0:0:0:ffff::1') } }
function Resolve-DnsName { param($Name, $Type, $Server, [switch]$DnsOnly, [switch]$NoHostsFile)
  $ip = if ($Name -eq 'example.com') { $real } else { $labAnswer }
  if ($ip) { [pscustomobject]@{ IPAddress = $ip } } else { throw (New-Object System.ComponentModel.Win32Exception 9003) } }
function Get-ChildItem { if ($shared) { [pscustomobject]@{ Name = $shared } } }
$extra = @(); $gateway = ''; $via = ''; $broken = $false; $dns = @('192.168.56.10'); $real = ''; $labAnswer = '192.168.56.10'; $shared = ''
"""


@unittest.skipUnless(shutil.which("powershell"), "needs Windows PowerShell")
class TestWindows(unittest.TestCase):
    # Nothing leaves this PC: a closed local port. Windows takes about 2 s to say "refused", which counts as reached.
    def outcome(self, change="", probe="'127.0.0.1:x'"):
        with tempfile.TemporaryDirectory() as tmp:
            saved, script = Path(tmp) / "result.json", Path(tmp) / "run.ps1"
            script.write_text(f"{FAKES}\n{change}\n& '{ROOT / 'lab' / 'check_isolation.ps1'}' -LabIp 192.168.56.20 -DnsIp 192.168.56.10"
                              f" -Probe {probe} -SaveTo '{saved}'\nexit $LASTEXITCODE\n", encoding="utf-8")
            done = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)],
                                  capture_output=True, text=True, errors="replace", timeout=60)
            self.assertTrue(saved.exists(), done.stdout + done.stderr)
            result = json.loads(saved.read_text(encoding="utf-8-sig"))
        failed = [c["check"] for c in result["checks"] if not c["passed"]]
        self.assertEqual(len(result["checks"]), 8)
        self.assertEqual((done.returncode, result["passed"]), (1, False) if failed else (0, True), done.stdout)
        return failed

    def test_isolated_and_each_fault(self):
        cases = [([], ""),
                 ([], "$real = '192.168.56.10'"),
                 (["only the lab address"], "$extra = @('192.168.200.7')"),
                 (["no default route"], "$gateway = '192.168.200.2'"),
                 (["no default route"], "$broken = $true"),
                 (["no other route out of the lab"], "$via = '192.168.200.2'"),
                 (["only the lab DNS is set"], "$dns = @('192.168.56.10', '8.8.8.8')"),
                 (["only the lab DNS is set"], "$dns = @()"),
                 (["real names do not resolve"], "$real = '93.184.216.34'"),
                 (["lab DNS answers lab names"], "$labAnswer = ''"),
                 (["no shared folder with the host"], "$shared = 'data'")]
        with ThreadPoolExecutor(4) as pool:
            found = list(pool.map(lambda c: self.outcome(c[1], "@()"), cases))
        for (expected, change), got in zip(cases, found):
            with self.subTest(change):
                self.assertEqual(got, expected)

    def test_somebody_answering_is_a_connection(self):
        import socket
        with socket.create_server(("127.0.0.1", 0)) as s:
            port = s.getsockname()[1]
            self.assertEqual(self.outcome(probe=f"'127.0.0.1:{port}'"), ["no connection to the internet"])
        self.assertEqual(self.outcome(probe=f"'127.0.0.1:{port}'"), ["no connection to the internet"])  # refused


if __name__ == "__main__":
    unittest.main()
