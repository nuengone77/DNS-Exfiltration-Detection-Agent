"""Send one attack session inside the isolated lab. Run on the Windows VM while the agent is running:

    python -m sim.lab_send --profile P05 --seed 1 --rate fast --plan     shows what would be sent, sends nothing
    python -m sim.lab_send --profile P05 --seed 1 --rate fast

It asks Windows for names that carry dummy data, as ordinary programs ask, so Sysmon and the agent see them.
It refuses to start unless lab/check_isolation.ps1 passes, and stops at the first sign of a way out: a route to
the internet, or an answer that is not the lab server's. Only .test zones of the lab. The data comes from the seed;
no file, screen or keyboard is read. Nothing is hidden and nothing tries to avoid detection.

Results: a record in data/sessions.yaml, and every name with its time in data/sim/.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import random
import socket
import subprocess
import sys
import time
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from agent.config import ROOT, ConfigError, load_config
from agent.sysmon import hide_user
from sim.plan import RATES, Plan, PlanError, add_arguments, plan_from
from sim.session_writer import SessionError, add_session, read_sessions

OUTSIDE = ("1.1.1.1", "8.8.8.8")
MAX_FAILURES = 3  # in a row


class Stop(Exception):
    """The lab is not as it must be."""


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def own_address(towards: str) -> str | None:
    """This machine's address on the way there, None without a way. Connecting a UDP socket sends nothing."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((towards, 9))
            return str(s.getsockname()[0])
    except OSError:
        return None


def check_no_way_out() -> None:
    for address in OUTSIDE:
        if own_address(address) is not None:
            raise Stop(f"there is a route to {address}: this machine is NOT isolated")


def check_isolation(dns_ip: str, save_to: Path) -> None:
    """The full check of lab/README.md section 4, for this side."""
    check_no_way_out()
    lab_ip = own_address(dns_ip)
    if lab_ip is None:
        raise Stop(f"no route to the lab server {dns_ip}")
    save_to.parent.mkdir(parents=True, exist_ok=True)
    done = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ROOT / "lab" / "check_isolation.ps1"),
                           "-LabIp", lab_ip, "-DnsIp", dns_ip, "-SaveTo", str(save_to)], timeout=120)
    if done.returncode:
        raise Stop("the isolation check did not pass")


def ask_windows(name: str) -> set[str]:
    """Through the Windows DNS client, like ping. Empty if there is no answer."""
    try:
        return {str(x[4][0]) for x in socket.getaddrinfo(name.encode("ascii"), None, socket.AF_INET)}
    except socket.gaierror:
        return set()


def image_path() -> str:
    """The program Sysmon will name. In a virtual environment that is not sys.executable."""
    path = sys.executable
    if os.name == "nt":
        buffer = ctypes.create_unicode_buffer(32768)
        if ctypes.windll.kernel32.GetModuleFileNameW(None, buffer, len(buffer)):
            path = buffer.value
    return hide_user(path, os.environ.get("USERNAME"))


def send(plan: Plan, rate: float, jitter: float, dns_ip: str, log: Callable[[dict[str, Any]], None],
         ask: Callable[[str], set[str]] = ask_windows, guard: Callable[[], None] = check_no_way_out,
         clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep) -> tuple[int, int, str]:
    """(names asked, names answered, how it ended)."""
    rng = random.Random(plan.seed)
    asked = answered = in_a_row = 0
    due = clock()
    try:
        for row in plan.rows:
            # After a delay it goes on at the set rate. Catching up would be a burst.
            due = max(due, clock())
            sleep(max(0.0, due - clock()))
            guard()
            at = utc_now()
            asked += 1
            found = ask(row.qname)
            log({"ts_utc": at, "seq": row.seq, "qname": row.qname, "answered": bool(found)})
            if found - {dns_ip}:
                raise Stop("an answer came from outside the lab server")
            answered += bool(found)
            in_a_row = 0 if found else in_a_row + 1
            if in_a_row >= MAX_FAILURES or not answered:
                raise Stop("the lab DNS server does not answer")
            due += rng.uniform(1 - jitter, 1 + jitter) / rate
    except Stop as e:
        return asked, answered, f"stopped: {e}"
    except KeyboardInterrupt:
        return asked, answered, "stopped by hand"
    return asked, answered, "complete"


def describe(plan: Plan, rate_class: str) -> str:
    rate = RATES[rate_class]
    lasts = timedelta(seconds=round((len(plan.rows) - 1) / rate))
    return (f"{len(plan.rows)} names under {plan.zone}, {plan.n_bytes} bytes of dummy data ({plan.payload_kind}, {plan.encoding})\n"
            f"rate {rate_class}: {rate} per second, about {lasts} (h:mm:ss)\n"
            f"first name: {plan.rows[0].qname}")


def main(arguments: list[str] | None = None, root: Path = ROOT, isolation: Callable[[str, Path], None] = check_isolation,
         **parts: Any) -> int:
    parser = argparse.ArgumentParser(prog="python -m sim.lab_send", description="Send one attack session inside the isolated lab")
    add_arguments(parser)
    parser.add_argument("--rate", required=True, choices=list(RATES))
    parser.add_argument("--jitter", type=float, default=0.2, help="0 to 0.5: how much the time between names varies")
    parser.add_argument("--scenario", default="A1", choices=("A1", "A2", "A3", "A4"))
    parser.add_argument("--plan", action="store_true", help="only show what would be sent")
    parser.add_argument("--config", type=Path, default=root / "configs" / "agent.yaml")
    args = parser.parse_args(arguments)
    sessions = root / "data" / "sessions.yaml"
    try:
        if not 0 <= args.jitter <= 0.5:
            raise PlanError("jitter: 0 to 0.5")
        plan = plan_from(args)
        print(describe(plan, args.rate))
        if args.plan:
            print("Nothing was sent.")
            return 0
        config = load_config(args.config, root)
        if not config.server_ip:
            raise ConfigError("server_ip is empty in the agent's settings: it is the address of the lab server")
        names = root / "data" / "sim" / f"{plan.key}.jsonl"
        if names.exists():
            raise PlanError(f"these names were sent before ({names.name}): use another --seed")
        known = {r["session_id"] for r in read_sessions(sessions)}
        session_id = f"atk-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}"
        if session_id in known:
            raise SessionError("a session with this start time exists: try again")
        isolation(config.server_ip, root / "data" / "sim" / f"{session_id}_isolation.json")
        names.parent.mkdir(parents=True, exist_ok=True)
        with open(names, "x", encoding="ascii", newline="\n") as f:
            def log(entry: dict[str, Any]) -> None:
                f.write(json.dumps(entry) + "\n")
                f.flush()

            print(f"\nSending as {session_id}. Ctrl+C stops it.", flush=True)
            start = utc_now()
            asked, answered, ended = send(plan, RATES[args.rate], args.jitter, config.server_ip, log, **parts)
            end = utc_now()
        add_session(sessions, {
            "session_id": session_id, "kind": "attack", "scenario": args.scenario, "tool": "exfil_sim", "split": plan.split,
            "agent_id": config.agent_id, "process": {"pid": os.getpid(), "image_path": image_path()},
            "registered_domain": plan.zone, "start_utc": start, "end_utc": end,
            "params": {"profile": plan.profile, "encoding": plan.encoding, "payload": plan.payload_kind, "bytes": plan.n_bytes,
                       "rate_qps": RATES[args.rate], "jitter": args.jitter},
            "rate_class": args.rate, "seed": plan.seed,
            "result": {"ended": ended, "names_planned": len(plan.rows), "names_asked": asked, "names_answered": answered,
                       "names_file": names.name}})
    except (PlanError, ConfigError, SessionError, Stop, OSError, subprocess.SubprocessError) as e:
        print(f"NOT DONE: {e}", file=sys.stderr)
        return 2
    print(f"{ended}: asked {asked} of {len(plan.rows)} names, {answered} answered. Recorded in {sessions}")
    print(f"Now on Kali:\n  .venv/bin/python -m lab.check_sim {plan.arguments}")
    return 0 if ended == "complete" and answered == asked else 1


if __name__ == "__main__":
    sys.exit(main())
