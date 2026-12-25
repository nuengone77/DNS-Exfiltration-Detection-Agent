"""Did every event of the agents reach the server exactly once? (AG-4, S7, X6) Run on the server machine:

    python -m lab.check_server

Reads the database only; the server may keep running. An agent's events are numbered without gaps, so a missing
number is an event that was lost on the way or changed on the agent's disk. Compare "last" with
`python -m agent --show 1` on the agent's machine: what still waits there is not here yet.
"""

from __future__ import annotations

import argparse
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m lab.check_server")
    parser.add_argument("--db", type=Path, default=ROOT / "data" / "server" / "server.db")
    path = parser.parse_args(arguments).db
    bad = False
    try:
        with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as db:
            rows = db.execute("SELECT agent_id, COUNT(*), COUNT(DISTINCT seq), MIN(seq), MAX(seq), SUM(scored = 0) FROM events GROUP BY agent_id").fetchall()
            for agent, count, different, first, last, unscored in rows:
                refused = db.execute("SELECT COUNT(DISTINCT seq) FROM rejected_events WHERE agent_id = ? AND seq BETWEEN ? AND ?", (agent, first, last)).fetchone()[0]
                missing, twice = last - first + 1 - different - refused, count - different
                bad |= bool(missing or twice or refused or first != 1)
                print(f"{agent}: {count} events, first {first}, last {last}, missing {missing}, twice {twice}, refused {refused}, not scored yet {unscored}")
    except sqlite3.Error as e:
        print(f"Cannot read {path}: {e}", file=sys.stderr)
        return 2
    if not rows:
        print("no events yet")
        return 1
    print("FAIL" if bad else "PASS: every event from 1 on is here exactly once")
    return int(bad)


if __name__ == "__main__":
    sys.exit(main())
