"""Does the agent record exactly what was looked up? (AG-2) Run on the Windows VM while the agent is running:

    python -m lab.check_agent            20 new names, half with ping, half with PowerShell
    python -m lab.check_agent --odd      how Sysmon writes unusual names (CR-001)

The names are harmless test names under exfil-lab.test. No data is sent, and this is not attack traffic.
It must be Resolve-DnsName or ping: Sysmon does not see nslookup (L4 in docs/known_limitations.md).
"""

from __future__ import annotations

import argparse
import base64
import json
import secrets
import subprocess
import sys
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path

from agent.config import ROOT, ConfigError, load_config

ZONE = "exfil-lab.test"
ODD = {"upper case": "UPPER-{s}", "dot at the end": "dot-{s}.zone.", "Thai": "th-{s}-\u0e17\u0e14\u0e2a\u0e2d\u0e1a", "e with accent": "lat-{s}-caf\u00e9",
       "punycode": "xn--caf-dma.idn-{s}", "control character": "ctl-{s}-a\u0001b", "space": "sp-{s}-a b", "underscore": "_und-{s}"}


def look_up(name: str, program: str) -> None:
    if not name.rstrip(".").endswith("." + ZONE):
        raise ValueError("only names of the lab zone")
    if program == "PING.EXE":
        command = ["ping", "-n", "1", "-w", "500", name]
    else:
        text = f"Resolve-DnsName -Type A -DnsOnly -ErrorAction SilentlyContinue -Name '{name}' | Out-Null"
        # Encoded, so that unusual characters arrive unchanged.
        command = ["powershell", "-NoProfile", "-EncodedCommand", base64.b64encode(text.encode("utf-16-le")).decode()]
    subprocess.run(command, capture_output=True, timeout=30)


def collected(folder: Path, mark: str) -> list[tuple[str, str]]:
    """(name, program) of the events that carry `mark`."""
    found = []
    for path in sorted(folder.glob("spool-*.jsonl")):
        for line in path.read_text(encoding="ascii").splitlines(keepends=True):
            if mark in line and line.endswith("\n"):
                event = json.loads(line)["event"]
                found.append((event["dns"]["qname"], (event["process"] or {}).get("name", "(unknown)")))
    return found


def wait_for(folder: Path, mark: str, count: int, wait_s: float) -> list[tuple[str, str]]:
    end = time.monotonic() + wait_s
    while len(collected(folder, mark)) < count and time.monotonic() < end:
        time.sleep(0.5)
    time.sleep(min(3, wait_s))  # duplicates would come late
    return collected(folder, mark)


def twenty(folder: Path, ask: Callable[[str, str], None], wait_s: float) -> bool:
    mark = secrets.token_hex(3)
    asked = [(f"check-{mark}-{i:02d}.{ZONE}", "PING.EXE" if i % 2 else "powershell.exe") for i in range(1, 21)]
    for name, program in asked:
        ask(name, program)
    found = wait_for(folder, mark, len(asked), wait_s)
    names = Counter(n for n, _ in found)
    missing = [n for n, _ in asked if not names[n]]
    twice = [n for n in names if names[n] > 1]
    wrong = [n for n, p in asked if names[n] and (n.lower(), p.lower()) not in {(a.lower(), b.lower()) for a, b in found}]
    for title, items in (("missing", missing), ("more than once", twice), ("wrong or unknown program", wrong)):
        print(f"{title}: {len(items)}  {', '.join(items)}")
    ok = not (missing or twice or wrong)
    print(f"{'PASS' if ok else 'FAIL'}: asked {len(asked)} names, the agent recorded {len(found)} events")
    return ok


def odd(folder: Path, ask: Callable[[str, str], None], wait_s: float) -> None:
    mark = secrets.token_hex(3)
    for pattern in ODD.values():
        name = pattern.format(s=mark)
        ask(name.replace("zone.", ZONE + ".") if name.endswith("zone.") else f"{name}.{ZONE}", "powershell.exe")
    found = [n for n, _ in wait_for(folder, mark, len(ODD), wait_s)]
    for title, pattern in ODD.items():
        start = ascii(pattern.split("{s}")[0].lower())[1:-1]
        seen = [ascii(n) for n in found if ascii(n.lower())[1:].startswith(start)]
        print(f"{title:18} {', '.join(seen) or 'no event'}")
    print("This only shows what Sysmon writes; there is no pass or fail.")


def main(arguments: list[str] | None = None, root: Path = ROOT, ask: Callable[[str, str], None] = look_up) -> int:
    parser = argparse.ArgumentParser(prog="python -m lab.check_agent", description="Compare lookups with what the agent recorded")
    parser.add_argument("--config", type=Path, default=root / "configs" / "agent.yaml")
    parser.add_argument("--odd", action="store_true", help="unusual names instead of the 20 normal ones")
    parser.add_argument("--wait", type=float, default=20, help="seconds to wait for the agent")
    args = parser.parse_args(arguments)
    try:
        folder = load_config(args.config, root).spool_dir
        if not (folder / "state.json").exists():
            raise ConfigError(f"nothing in {folder}: start the agent first (python -m agent)")
        if args.odd:
            odd(folder, ask, args.wait)
            return 0
        return 0 if twenty(folder, ask, args.wait) else 1
    except (ConfigError, OSError) as e:
        print(f"Not done: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
