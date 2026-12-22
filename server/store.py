"""SQLite storage for the P0 skeleton. Values are always bound parameters, never SQL text."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Mapping
from contextlib import closing
from pathlib import Path
from typing import Any

from common.domain import split_qname

_TABLES = """
CREATE TABLE IF NOT EXISTS batches (
    agent_id TEXT NOT NULL, batch_seq INTEGER NOT NULL, body_sha256 TEXT NOT NULL,
    PRIMARY KEY (agent_id, batch_seq));
CREATE TABLE IF NOT EXISTS events (
    agent_id TEXT NOT NULL, event_id TEXT NOT NULL, seq INTEGER NOT NULL, ts_utc TEXT NOT NULL,
    registered_domain TEXT NOT NULL, scored INTEGER NOT NULL DEFAULT 0, body TEXT NOT NULL,
    PRIMARY KEY (agent_id, event_id));
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT, created_utc TEXT NOT NULL, severity TEXT NOT NULL,
    status TEXT NOT NULL, agent_id TEXT NOT NULL, registered_domain TEXT NOT NULL, body TEXT NOT NULL);
"""
_FILTERS = ("severity", "agent_id", "status", "registered_domain")


class Store:
    def __init__(self, path: Path) -> None:
        self._path = path
        self._write = threading.Lock()
        with closing(self._connect()) as db:
            db.executescript(_TABLES)

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._path, timeout=10)

    def add_batch(self, agent_id: str, seq: int, body_sha256: str,
                  events: list[dict[str, Any]]) -> tuple[str, list[dict[str, Any]]]:
        """("accepted", new events) | ("duplicate", []) | ("conflict", []). All or nothing."""
        with self._write, closing(self._connect()) as db, db:
            row = db.execute("SELECT body_sha256 FROM batches WHERE agent_id = ? AND batch_seq = ?",
                             (agent_id, seq)).fetchone()
            if row:
                return ("duplicate" if row[0] == body_sha256 else "conflict"), []
            last = db.execute("SELECT MAX(batch_seq) FROM batches WHERE agent_id = ?",
                              (agent_id,)).fetchone()[0]
            if last is not None and seq < last:
                return "conflict", []
            db.execute("INSERT INTO batches VALUES (?, ?, ?)", (agent_id, seq, body_sha256))
            new = []
            for event in events:
                domain = split_qname(event["dns"]["qname"]).registered_domain
                added = db.execute(
                    "INSERT OR IGNORE INTO events (agent_id, event_id, seq, ts_utc, registered_domain, body)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (agent_id, event["event_id"], event["seq"], event["ts_utc"], domain, json.dumps(event)))
                if added.rowcount:
                    new.append(event)
            return "accepted", new

    def add_scores(self, agent_id: str, event_ids: list[str], alerts: list[dict[str, Any]]) -> None:
        with self._write, closing(self._connect()) as db, db:
            db.executemany(
                "INSERT INTO alerts (created_utc, severity, status, agent_id, registered_domain, body)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                [(a["created_utc"], a["severity"], a["status"], a["agent_id"], a["registered_domain"],
                  json.dumps(a)) for a in alerts])
            db.executemany("UPDATE events SET scored = 1 WHERE agent_id = ? AND event_id = ?",
                           [(agent_id, e) for e in event_ids])

    def alerts(self, filters: Mapping[str, str | None], since: str | None, limit: int,
               before_id: int | None) -> tuple[list[dict[str, Any]], str | None]:
        """Newest first. The second value is the cursor for the next page, or None."""
        where, values = ["1"], []
        for column in _FILTERS:  # fixed names, never taken from the request
            if filters.get(column) is not None:
                where.append(f"{column} = ?")
                values.append(filters[column])
        if since is not None:
            where.append("created_utc >= ?")
            values.append(since)
        if before_id is not None:
            where.append("id < ?")
            values.append(before_id)
        with closing(self._connect()) as db:
            rows = db.execute(f"SELECT id, body FROM alerts WHERE {' AND '.join(where)}"
                              " ORDER BY id DESC LIMIT ?", (*values, limit + 1)).fetchall()
        page = [{**json.loads(body), "alert_id": f"a-{i:06d}"} for i, body in rows[:limit]]
        return page, str(rows[limit - 1][0]) if len(rows) > limit else None
