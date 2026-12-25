"""Is this Kali VM cut off from the internet? (O-3) Run before every attack scenario.

    python -m lab.check_isolation --lab-ip 192.168.56.10

Prints PASS or FAIL for each check and at the end, and saves the result in results/isolation/.
Exit code 0 only if everything passed. What cannot be checked counts as FAIL.
Start the lab DNS server first. The Windows VM has its own script: lab/check_isolation.ps1

With the network still on NAT this makes one real connection attempt to each address in PROBES
and one real lookup of example.com. That is how it notices.
"""

from __future__ import annotations

import argparse
import errno
import ipaddress
import json
import re
import socket
import subprocess
import sys
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

from common.schema import format_utc
from lab.dns_server import ask
from server.config import ROOT

PROBES = ("1.1.1.1", "8.8.8.8")
PROBE_V6 = "2606:4700:4700::1111"
LAB_NAME, REAL_NAME = "isolation-check.exfil-lab.test", "example.com"
LAB_PORTS = (53, 8000)


class CannotCheck(Exception):
    pass


def run(*command: str) -> str:
    try:
        return subprocess.run(command, capture_output=True, text=True, check=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError) as e:
        raise CannotCheck(f"`{' '.join(command)}` failed: {type(e).__name__}") from None


def has_route(address: str) -> bool:
    """Asks the system only: connecting a UDP socket sends nothing."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.connect((address, 9))
        return True
    except OSError as e:
        if e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
            return False
        raise CannotCheck(f"unexpected error {e.errno} for {address}") from None


def can_connect(address: str) -> bool:
    try:
        socket.create_connection((address, 443), timeout=3).close()
        return True
    except ConnectionRefusedError:
        return True  # somebody answered
    except OSError:
        return False


def resolve(name: str) -> list[str]:
    try:
        return sorted({str(x[4][0]) for x in socket.getaddrinfo(name, None)})
    except socket.gaierror:
        return []


class Check:
    """Every method returns (passed, what was seen)."""

    def __init__(self, lab_ip: str, dns_ip: str, prefix: int) -> None:
        self.lab_ip, self.dns_ip = lab_ip, dns_ip
        self.network = ipaddress.ip_network(f"{lab_ip}/{prefix}", strict=False)

    def _in_lab(self, address: str) -> bool:
        return ipaddress.ip_address(address) in self.network

    def only_the_lab_address(self) -> tuple[bool, str]:
        found = [a["local"] for link in json.loads(run("ip", "-j", "addr")) for a in link.get("addr_info", [])]
        other = [a for a in found if not (ip := ipaddress.ip_address(a)).is_loopback and not ip.is_link_local and a != self.lab_ip]
        return self.lab_ip in found and not other, f"addresses: {', '.join(found)}"

    def no_default_route(self) -> tuple[bool, str]:
        routes = [r for v in ("-4", "-6") for r in json.loads(run("ip", "-j", v, "route", "show", "default") or "[]")]
        return not routes, "none" if not routes else f"via {', '.join(str(r.get('gateway') or r.get('dev')) for r in routes)}"

    def no_route_to_the_internet(self) -> tuple[bool, str]:
        routed = [a for a in (*PROBES, PROBE_V6) if has_route(a)]
        return not routed, f"route to {', '.join(routed)}" if routed else "none"

    def no_connection_to_the_internet(self) -> tuple[bool, str]:
        reached = [a for a in PROBES if can_connect(a)]
        return not reached, f"REACHED {', '.join(reached)}" if reached else f"no answer from {', '.join(PROBES)}"

    def only_the_lab_dns_is_set(self) -> tuple[bool, str]:
        try:
            text = Path("/etc/resolv.conf").read_text(encoding="utf-8")
        except FileNotFoundError:
            return True, "no DNS server set"
        except (OSError, UnicodeDecodeError):
            raise CannotCheck("/etc/resolv.conf is unreadable") from None
        servers = re.findall(r"^\s*nameserver\s+([^\s%#]+)", text, re.M)
        other = [s for s in servers if not self._in_lab(s) and not ipaddress.ip_address(s).is_loopback]
        return not other, f"DNS servers: {', '.join(servers) or 'none'}"

    def real_names_do_not_resolve(self) -> tuple[bool, str]:
        found = resolve(REAL_NAME)
        return all(self._in_lab(a) for a in found), f"{REAL_NAME}: {', '.join(found) or 'not found'}"

    def lab_dns_answers_lab_names_only(self) -> tuple[bool, str]:
        try:
            (code, found), (real_code, real) = ask(self.dns_ip, LAB_NAME), ask(self.dns_ip, REAL_NAME)
        except OSError:
            return False, f"no answer from {self.dns_ip}: is the lab DNS server running?"
        ok = code == "NOERROR" and bool(found) and all(map(self._in_lab, found))
        real_ok = (real_code == "NXDOMAIN" and not real) or (real_code == "NOERROR" and bool(real) and all(map(self._in_lab, real)))
        return ok and real_ok, f"{LAB_NAME}: {code} {' '.join(found)}; {REAL_NAME}: {real_code} {' '.join(real)}"

    def lab_services_are_not_on_all_addresses(self) -> tuple[bool, str]:
        used = [line.split()[4] for line in run("ss", "-H", "-lntu").splitlines() if line.strip()]
        ours = [a for a in used if int(a.rpartition(":")[2]) in LAB_PORTS]
        wrong = [a for a in ours if (host := a.rpartition(":")[0].strip("[]").partition("%")[0]) != self.lab_ip
                 and not host.startswith("127.") and host != "::1"]
        return not wrong, f"ports {' and '.join(map(str, LAB_PORTS))}: {', '.join(ours) or 'not in use'}"

    def all(self) -> list[Callable[[], tuple[bool, str]]]:
        return [self.only_the_lab_address, self.no_default_route, self.no_route_to_the_internet,
                self.no_connection_to_the_internet, self.only_the_lab_dns_is_set, self.real_names_do_not_resolve,
                self.lab_dns_answers_lab_names_only, self.lab_services_are_not_on_all_addresses]


def main(arguments: list[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(prog="python -m lab.check_isolation", description="Isolation check for the Kali VM")
    parser.add_argument("--lab-ip", required=True, type=ipaddress.IPv4Address, help="this VM's Host-only address")
    parser.add_argument("--dns-ip", type=ipaddress.IPv4Address, help="the lab DNS server, if it is not this VM")
    parser.add_argument("--prefix", type=int, choices=range(16, 31), default=24, metavar="16-30")
    args = parser.parse_args(arguments)
    check = Check(str(args.lab_ip), str(args.dns_ip or args.lab_ip), args.prefix)
    results = []
    for one in check.all():
        try:
            passed, seen = one()
        except CannotCheck as e:
            passed, seen = False, f"COULD NOT CHECK: {e}"
        except (ValueError, KeyError, IndexError, TypeError) as e:
            passed, seen = False, f"COULD NOT CHECK: unexpected output ({type(e).__name__})"
        name = one.__name__.replace("_", " ")
        results.append({"check": name, "passed": passed, "seen": seen})
        print(f"{'PASS' if passed else 'FAIL'}  {name}  ({seen})")
    isolated = all(r["passed"] for r in results)
    print("\nPASS: isolated on this side. Run lab/check_isolation.ps1 on the Windows VM too." if isolated
          else "\nFAIL: do NOT run any attack scenario.")
    now = datetime.now(timezone.utc)
    folder = root / "results" / "isolation"
    try:
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"kali_{now:%Y%m%dT%H%M%S}.json"
        path.write_text(json.dumps({"machine": "kali", "at_utc": format_utc(now), "lab_ip": str(args.lab_ip),
                                    "passed": isolated, "checks": results}, indent=1), encoding="utf-8")
        print(f"Saved: {path}")
    except OSError as e:
        print(f"The result was not saved: {e}")
    return 0 if isolated else 1


if __name__ == "__main__":
    sys.exit(main())
