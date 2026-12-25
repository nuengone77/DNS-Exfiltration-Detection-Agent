"""Counts requests refused before their sender was proven (audit log, N1).

Anyone on the lab network can cause these, as often as they like. They are therefore counted
in memory and written as one audit row per kind and minute, so a flood cannot fill the
database or slow it down. A crash loses at most the last minute.
"""

from __future__ import annotations

import threading
from typing import Any

MAX_KEYS = 200


class RefusalCounter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seen: dict[tuple[str, str | None, str | None, str], list[Any]] = {}  # -> [count, first, last]

    def add(self, action: str, agent_id: str | None, client: str | None, reason: str, now: str) -> None:
        with self._lock:
            key = (action, agent_id, client, reason)
            if key not in self._seen and len(self._seen) >= MAX_KEYS:
                key = (action, None, None, reason)  # too many senders: keep only the totals
            entry = self._seen.setdefault(key, [0, now, now])
            entry[0] += 1
            entry[2] = now

    def take(self) -> list[tuple[str, dict[str, Any]]]:
        """(action, detail) rows for the audit log; the counts start again from zero."""
        with self._lock:
            seen, self._seen = self._seen, {}
        return [(action, {"agent_id": agent_id, "client": client, "reason": reason, "count": count,
                          "first_utc": first, "last_utc": last})
                for (action, agent_id, client, reason), (count, first, last) in seen.items()]
