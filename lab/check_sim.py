"""Did an attack session of sim/lab_send.py arrive? (G-3, X6) Run on Kali with the arguments the sender printed:

    python -m lab.check_sim --profile P05 --encoding base32 --payload random --bytes 1000 --seed 1 --zone exfil-lab.test --split dev

It makes the same names again and looks for them in the lab DNS log and among the events at the detection server.
From the names in the DNS log alone it puts the dummy data together and compares it with what was sent.
PASS means that the whole session arrived. It says nothing about detection: see the dashboard for that.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from collections import Counter
from contextlib import closing
from pathlib import Path

from sim.plan import PlanError, add_arguments, plan_from, put_together

ROOT = Path(__file__).resolve().parents[1]


def in_dns_log(folder: Path, wanted: set[str]) -> dict[str, str]:
    """name -> time of its first query, in the order they arrived."""
    found: dict[str, str] = {}
    for path in sorted(folder.glob("dns_*.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines(keepends=True):
            if not line.endswith("\n"):  # still being written
                continue
            entry = json.loads(line)
            name = (entry["qname"] or "").lower()
            if name in wanted:
                found.setdefault(name, entry["ts_utc"])
    return found


def at_server(path: Path, zone: str, wanted: set[str]) -> tuple[Counter[str], Counter[str]]:
    """(events per name, events per program)."""
    names: Counter[str] = Counter()
    programs: Counter[str] = Counter()
    with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as db:
        for (body,) in db.execute("SELECT body FROM events WHERE registered_domain = ?", (zone,)):
            event = json.loads(body)
            name = event["dns"]["qname"].lower().rstrip(".")
            if name in wanted:
                names[name] += 1
                programs[(event["process"] or {}).get("name", "(unknown)")] += 1
    return names, programs


def main(arguments: list[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(prog="python -m lab.check_sim", description="Did an attack session arrive completely?")
    add_arguments(parser)
    parser.add_argument("--dns-log", type=Path, default=root / "data" / "lab" / "dns")
    parser.add_argument("--db", type=Path, default=root / "data" / "server" / "server.db")
    args = parser.parse_args(arguments)
    try:
        plan = plan_from(args)
        wanted = {r.qname for r in plan.rows}
        seen = in_dns_log(args.dns_log, wanted)
        events, programs = at_server(args.db, plan.zone, wanted)
    except (PlanError, OSError, ValueError, sqlite3.Error) as e:
        print(f"Not checked: {e}", file=sys.stderr)
        return 2
    times = list(seen.values())
    whole = put_together(plan, list(seen)) == plan.payload if seen else False
    twice = sum(n > 1 for n in events.values())
    print(f"DNS server:       {len(seen)} of {len(wanted)} names" + (f", {times[0]} to {times[-1]}" if times else ""))
    print(f"dummy data:       {'put together again, same as sent' if whole else 'NOT complete'} ({plan.n_bytes} bytes)")
    print(f"detection server: {len(events)} of {len(wanted)} names, {twice} more than once, from {', '.join(programs) or 'nothing'}")
    ok = whole and len(seen) == len(events) == len(wanted) and not twice
    print("PASS: the whole session arrived" if ok else "FAIL: see above")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
