"""SQLite storage. Values are always bound parameters, never SQL text.

- Events are saved before they are scored (A6).
- audit_log only accepts new rows. Triggers stop changes made through SQL; they do not stop
  someone who can edit the database file.
- `now` is always the server's clock in contract format. Event times come from the agent.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections import Counter
from collections.abc import Iterable, Mapping
from contextlib import closing
from pathlib import Path
from typing import Any

from common.domain import split_qname, wire_name
from common.schema import parse_utc

DB_VERSION = 3
MAX_SEQ = 2**53 - 1

_TABLES = """
CREATE TABLE agents (
    agent_id TEXT PRIMARY KEY, first_registered_utc TEXT NOT NULL, silent_noted INTEGER NOT NULL DEFAULT 0);
CREATE TABLE batches (
    agent_id TEXT NOT NULL REFERENCES agents, batch_seq INTEGER NOT NULL, events_sha256 TEXT NOT NULL,
    received_utc TEXT NOT NULL, ts_sent_utc TEXT NOT NULL,
    PRIMARY KEY (agent_id, batch_seq));
CREATE TABLE events (
    agent_id TEXT NOT NULL REFERENCES agents, event_id TEXT NOT NULL, seq INTEGER NOT NULL,
    batch_seq INTEGER NOT NULL, received_utc TEXT NOT NULL, ts_utc TEXT NOT NULL,
    registered_domain TEXT NOT NULL,
    scored INTEGER NOT NULL DEFAULT 0,  -- 0 waiting, 1 done, 2 the model cannot score it
    body TEXT NOT NULL,
    PRIMARY KEY (agent_id, event_id));
CREATE INDEX events_seq ON events (agent_id, seq);
CREATE INDEX events_received ON events (received_utc);
CREATE INDEX events_waiting ON events (scored) WHERE scored = 0;
CREATE TABLE rejected_events (
    agent_id TEXT NOT NULL REFERENCES agents, batch_seq INTEGER NOT NULL, position INTEGER NOT NULL,
    seq INTEGER, reason TEXT NOT NULL,
    PRIMARY KEY (agent_id, batch_seq, position));
CREATE INDEX rejected_seq ON rejected_events (agent_id, seq);
CREATE TABLE heartbeats (
    agent_id TEXT NOT NULL REFERENCES agents, ts_utc TEXT NOT NULL, received_utc TEXT NOT NULL,
    clock_offset_ms INTEGER NOT NULL, body TEXT NOT NULL,
    PRIMARY KEY (agent_id, ts_utc));
CREATE TABLE incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL REFERENCES agents,
    registered_domain TEXT NOT NULL, first_utc TEXT NOT NULL, last_utc TEXT NOT NULL,
    alert_count INTEGER NOT NULL, max_severity TEXT NOT NULL, processes TEXT NOT NULL);
CREATE INDEX incidents_key ON incidents (agent_id, registered_domain);
CREATE INDEX incidents_last ON incidents (last_utc);
CREATE TABLE alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT, created_utc TEXT NOT NULL, severity TEXT NOT NULL,
    status TEXT NOT NULL, agent_id TEXT NOT NULL REFERENCES agents, registered_domain TEXT NOT NULL,
    incident_id INTEGER NOT NULL REFERENCES incidents,
    window_key TEXT UNIQUE,  -- one alert per agent, domain, window and severity; NULL for query alerts
    body TEXT NOT NULL);
CREATE TABLE scoring_runs (at_utc TEXT NOT NULL, events INTEGER NOT NULL, seconds REAL NOT NULL);
CREATE INDEX alerts_time ON alerts (created_utc);
CREATE INDEX alerts_incident ON alerts (incident_id);
CREATE TABLE users (username TEXT PRIMARY KEY, role TEXT NOT NULL, password_hash TEXT NOT NULL);
CREATE TABLE sessions (
    token_sha256 TEXT PRIMARY KEY, username TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
    created_utc TEXT NOT NULL, last_used_utc TEXT NOT NULL);
CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, at_utc TEXT NOT NULL, actor TEXT NOT NULL,
    action TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
"""
_SEVERITIES = ("INFO", "MEDIUM", "HIGH")
MAX_INCIDENT_PROCESSES = 20
MAX_RELATED = 100
_FILTERS = ("severity", "agent_id", "status", "registered_domain")


class StoreError(RuntimeError):
    """The database file cannot be used by this version of the server."""


def _audit(db: sqlite3.Connection, now: str, actor: str, action: str, detail: Mapping[str, Any]) -> None:
    db.execute("INSERT INTO audit_log (at_utc, actor, action, detail) VALUES (?, ?, ?, ?)",
               (now, actor, action, json.dumps(detail)))


class Store:
    def __init__(self, path: Path, agent_ids: Iterable[str], now: str, incident_gap_s: int = 120) -> None:
        self._path, self._incident_gap_s = path, incident_gap_s
        self._write = threading.Lock()
        try:
            with closing(self._connect()) as db:
                version = db.execute("PRAGMA user_version").fetchone()[0]
                if version == 0 and not db.execute("SELECT 1 FROM sqlite_master").fetchone():
                    db.executescript(f"BEGIN; {_TABLES} PRAGMA user_version = {DB_VERSION}; COMMIT;")
                elif version != DB_VERSION:
                    raise StoreError("the database was made by another version of the server")
                db.execute("PRAGMA journal_mode = WAL")  # reading alerts does not block saving events
                with db:
                    db.executemany("INSERT OR IGNORE INTO agents (agent_id, first_registered_utc) VALUES (?, ?)",
                                   [(a, now) for a in agent_ids])
        except sqlite3.Error as e:
            raise StoreError(f"the database cannot be opened ({type(e).__name__})") from None

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self._path, timeout=10)
        db.execute("PRAGMA foreign_keys = ON")
        return db

    def add_batch(self, agent_id: str, batch_seq: int, events_sha256: str, ts_sent_utc: str, now: str,
                  events: list[dict[str, Any]],
                  rejected: list[tuple[int, Any, str]]) -> tuple[str, list[dict[str, Any]]]:
        """("accepted", new events) | ("duplicate", []) | ("conflict", []). All or nothing.

        `rejected` holds (position in the batch, seq as sent, reason).
        """
        rejected = [(position, seq if type(seq) is int and 1 <= seq <= MAX_SEQ else None, reason)
                    for position, seq, reason in rejected]
        with self._write, closing(self._connect()) as db, db:
            row = db.execute("SELECT events_sha256 FROM batches WHERE agent_id = ? AND batch_seq = ?",
                             (agent_id, batch_seq)).fetchone()
            if row:
                if row[0] != events_sha256:
                    return "conflict", []
                _audit(db, now, f"agent:{agent_id}", "batch_duplicate", {"batch_seq": batch_seq})
                return "duplicate", []
            last = db.execute("SELECT MAX(batch_seq) FROM batches WHERE agent_id = ?",
                              (agent_id,)).fetchone()[0]
            if last is not None and batch_seq < last:
                return "conflict", []
            highest = db.execute(
                "SELECT MAX(m) FROM (SELECT MAX(seq) AS m FROM events WHERE agent_id = ?"
                " UNION ALL SELECT MAX(seq) FROM rejected_events WHERE agent_id = ?)",
                (agent_id, agent_id)).fetchone()[0]
            db.execute("INSERT INTO batches VALUES (?, ?, ?, ?, ?)",
                       (agent_id, batch_seq, events_sha256, now, ts_sent_utc))
            db.executemany("INSERT INTO rejected_events VALUES (?, ?, ?, ?, ?)",
                           [(agent_id, batch_seq, *r) for r in rejected])
            new, reused = [], 0
            for event in events:
                known = db.execute("SELECT 1 FROM events WHERE agent_id = ? AND seq = ?",
                                   (agent_id, event["seq"])).fetchone()
                domain = split_qname(wire_name(event["dns"]["qname"])).registered_domain
                added = db.execute(
                    "INSERT OR IGNORE INTO events (agent_id, event_id, seq, batch_seq, received_utc,"
                    " ts_utc, registered_domain, body) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (agent_id, event["event_id"], event["seq"], batch_seq, now, event["ts_utc"], domain,
                     json.dumps(event)))
                if added.rowcount:
                    new.append(event)
                    reused += known is not None
            # Numbers skipped by this batch, compared with everything received before it.
            missing, previous = 0, highest
            for seq in sorted({e["seq"] for e in events} | {s for _, s, _ in rejected if s is not None}):
                if previous is not None and seq > previous + 1:
                    missing += seq - previous - 1
                previous = seq if previous is None else max(previous, seq)
            if missing:
                _audit(db, now, "server", "seq_gap", {"agent_id": agent_id, "batch_seq": batch_seq,
                                                      "missing": missing})
            if reused:
                _audit(db, now, "server", "seq_reused", {"agent_id": agent_id, "batch_seq": batch_seq,
                                                         "events": reused})
            _audit(db, now, f"agent:{agent_id}", "batch_accepted", {
                "batch_seq": batch_seq, "accepted": len(new), "duplicate_events": len(events) - len(new),
                "rejected": dict(Counter(reason for _, _, reason in rejected))})
            return "accepted", new

    def add_heartbeat(self, agent_id: str, heartbeat: Mapping[str, Any], clock_offset_ms: int, now: str) -> bool:
        """False if it is not newer than the last one, so a replayed heartbeat cannot hide a silent agent."""
        with self._write, closing(self._connect()) as db, db:
            last = db.execute("SELECT MAX(ts_utc) FROM heartbeats WHERE agent_id = ?", (agent_id,)).fetchone()[0]
            if last is not None and heartbeat["ts_utc"] <= last:
                return False
            db.execute("INSERT INTO heartbeats VALUES (?, ?, ?, ?, ?)",
                       (agent_id, heartbeat["ts_utc"], now, clock_offset_ms, json.dumps(heartbeat)))
            back = db.execute("UPDATE agents SET silent_noted = 0 WHERE agent_id = ? AND silent_noted = 1",
                              (agent_id,))
            if back.rowcount:
                _audit(db, now, "server", "agent_back", {"agent_id": agent_id})
            return True

    def note_silent(self, agent_id: str, last_heartbeat_utc: str | None, now: str) -> bool:
        """Write one audit row per silent period. True if this call wrote it."""
        with self._write, closing(self._connect()) as db, db:
            changed = db.execute(
                "UPDATE agents SET silent_noted = 1 WHERE agent_id = ? AND silent_noted = 0"
                # A heartbeat may have arrived since the caller looked.
                " AND (SELECT received_utc FROM heartbeats WHERE agent_id = ? ORDER BY ts_utc DESC LIMIT 1) IS ?",
                (agent_id, agent_id, last_heartbeat_utc))
            if changed.rowcount:
                _audit(db, now, "server", "agent_silent",
                       {"agent_id": agent_id, "last_heartbeat_utc": last_heartbeat_utc})
            return bool(changed.rowcount)

    def last_heartbeat_utc(self, agent_id: str) -> str | None:
        """Server time of the last heartbeat that counted."""
        with closing(self._connect()) as db:
            row = db.execute("SELECT received_utc FROM heartbeats WHERE agent_id = ?"
                             " ORDER BY ts_utc DESC LIMIT 1", (agent_id,)).fetchone()
        return row[0] if row else None

    def agent_state(self, agent_id: str) -> tuple[str | None, dict[str, Any] | None, int]:
        """(server time of the last heartbeat, its content, event numbers never received)."""
        with closing(self._connect()) as db:
            row = db.execute("SELECT received_utc, body FROM heartbeats WHERE agent_id = ?"
                             " ORDER BY ts_utc DESC LIMIT 1", (agent_id,)).fetchone()
            low, high, seen = db.execute(
                "SELECT MIN(seq), MAX(seq), COUNT(DISTINCT seq) FROM (SELECT seq FROM events WHERE agent_id = ?"
                " UNION ALL SELECT seq FROM rejected_events WHERE agent_id = ? AND seq IS NOT NULL)",
                (agent_id, agent_id)).fetchone()
        missing = high - low + 1 - seen if seen else 0
        return (row[0], json.loads(row[1]), missing) if row else (None, None, missing)

    def audit(self, now: str, action: str, detail: Mapping[str, Any], actor: str = "server") -> None:
        self.audit_many(now, [(action, detail)], actor)

    def audit_many(self, now: str, rows: Iterable[tuple[str, Mapping[str, Any]]], actor: str = "server") -> None:
        with self._write, closing(self._connect()) as db, db:
            for action, detail in rows:
                _audit(db, now, actor, action, detail)

    def note_start(self, now: str, settings: Mapping[str, Any]) -> list[str]:
        """Write the settings in use. Returns the names of those that differ from the last start."""
        settings = json.loads(json.dumps(settings))
        with self._write, closing(self._connect()) as db, db:
            row = db.execute("SELECT detail FROM audit_log WHERE action = 'server_started'"
                             " ORDER BY id DESC LIMIT 1").fetchone()
            _audit(db, now, "server", "server_started", settings)
            before = json.loads(row[0]) if row else settings
            changed = {k: {"from": before.get(k), "to": settings.get(k)} for k in sorted(before.keys() | settings.keys())
                       if before.get(k) != settings.get(k)}
            if changed:
                _audit(db, now, "server", "config_changed", changed)
        return list(changed)

    def unscored(self, limit: int) -> list[dict[str, Any]]:
        """Events waiting for a score, in the order they were saved."""
        with closing(self._connect()) as db:
            return [json.loads(b) for (b,) in db.execute(
                "SELECT body FROM events WHERE scored = 0 ORDER BY rowid LIMIT ?", (limit,))]

    def recently_scored(self, received_since: str, limit: int) -> list[dict[str, Any]]:
        """The newest `limit` scored events received since then, oldest first."""
        with closing(self._connect()) as db:
            rows = db.execute("SELECT body FROM events WHERE received_utc >= ? AND scored = 1"
                              " ORDER BY received_utc DESC, rowid DESC LIMIT ?", (received_since, limit)).fetchall()
        return [json.loads(b) for (b,) in reversed(rows)]

    def add_scores(self, events: list[tuple[str, str]], alerts: list[dict[str, Any]],
                   run: tuple[str, float] | None = None) -> None:
        """Save alerts and mark (agent_id, event_id) as scored, together or not at all."""
        with self._write, closing(self._connect()) as db, db:
            for a in alerts:
                w = a["window"]
                key = json.dumps([a["agent_id"], a["registered_domain"], w["window_s"], w["start_utc"],
                                  a["severity"]]) if w else None
                if key and db.execute("SELECT 1 FROM alerts WHERE window_key = ?", (key,)).fetchone():
                    continue
                db.execute("INSERT INTO alerts (created_utc, severity, status, agent_id, registered_domain,"
                           " incident_id, window_key, body) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                           (a["created_utc"], a["severity"], a["status"], a["agent_id"], a["registered_domain"],
                            self._incident(db, a), key, json.dumps(a)))
            db.executemany("UPDATE events SET scored = 1 WHERE agent_id = ? AND event_id = ?", events)
            if run:
                db.execute("INSERT INTO scoring_runs VALUES (?, ?, ?)", (run[0], len(events), run[1]))

    def _incident(self, db: sqlite3.Connection, alert: Mapping[str, Any]) -> int:
        """Add the alert to the open incident of its agent and domain, or start a new one."""
        when, severity = alert["created_utc"], alert["severity"]
        names = alert["window"]["processes"] if alert["window"] else \
            [alert["source_process"]["name"]] if alert["source_process"] else []
        row = db.execute("SELECT id, last_utc, max_severity, processes FROM incidents"
                         " WHERE agent_id = ? AND registered_domain = ? ORDER BY id DESC LIMIT 1",
                         (alert["agent_id"], alert["registered_domain"])).fetchone()
        if row and (parse_utc(when) - parse_utc(row[1])).total_seconds() <= self._incident_gap_s:
            names = list(dict.fromkeys([*json.loads(row[3]), *names]))[:MAX_INCIDENT_PROCESSES]
            db.execute("UPDATE incidents SET last_utc = ?, alert_count = alert_count + 1, max_severity = ?,"
                       " processes = ? WHERE id = ?",
                       (max(when, row[1]), max(severity, row[2], key=_SEVERITIES.index), json.dumps(names), row[0]))
            return row[0]
        return db.execute("INSERT INTO incidents (agent_id, registered_domain, first_utc, last_utc, alert_count,"
                          " max_severity, processes) VALUES (?, ?, ?, ?, 1, ?, ?)",
                          (alert["agent_id"], alert["registered_domain"], when, when, severity,
                           json.dumps(names))).lastrowid

    def mark_unscorable(self, event: Mapping[str, Any], now: str, error: str) -> None:
        key = (event["agent_id"], event["event_id"])
        with self._write, closing(self._connect()) as db, db:
            db.execute("UPDATE events SET scored = 2 WHERE agent_id = ? AND event_id = ?", key)
            _audit(db, now, "server", "event_not_scored", {"agent_id": key[0], "event_id": key[1], "error": error})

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
        return [_alert(*r) for r in rows[:limit]], _cursor(rows, limit)

    def alert_detail(self, number: int) -> dict[str, Any] | None:
        with closing(self._connect()) as db:
            row = db.execute("SELECT id, body, incident_id FROM alerts WHERE id = ?", (number,)).fetchone()
            if row is None:
                return None
            alert = _alert(row[0], row[1])
            event = db.execute("SELECT body FROM events WHERE agent_id = ? AND event_id = ?",
                               (alert["agent_id"], alert["event_id"])).fetchone()
            related = db.execute("SELECT id FROM alerts WHERE incident_id = ? AND id != ? ORDER BY id DESC LIMIT ?",
                                 (row[2], number, MAX_RELATED)).fetchall()
        return {"alert": alert, "event": json.loads(event[0]) if event else None,
                "related_alert_ids": [_alert_id(i) for (i,) in related]}

    def triage(self, number: int, username: str, status: str, note: str | None, now: str) -> dict[str, Any] | None:
        """Change the status and write the audit row together. The audit log keeps every earlier note."""
        with self._write, closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT body FROM alerts WHERE id = ?", (number,)).fetchone()
            if row is None:
                return None
            alert = json.loads(row[0])
            _audit(db, now, f"user:{username}", "triage", {
                "alert_id": _alert_id(number), "from": alert["status"], "to": status, "note": note})
            alert.update(status=status, triage={"by": username, "at": now, "note": note})
            db.execute("UPDATE alerts SET status = ?, body = ? WHERE id = ?", (status, json.dumps(alert), number))
        return {**alert, "alert_id": _alert_id(number)}

    def incidents(self, since: str, limit: int, before_id: int | None) -> tuple[list[dict[str, Any]], str | None]:
        """Incidents still active at or after `since`, the one that started last first."""
        with closing(self._connect()) as db:
            rows = db.execute("SELECT id, agent_id, registered_domain, first_utc, last_utc, alert_count, max_severity,"
                              " processes FROM incidents WHERE last_utc >= ? AND id < ? ORDER BY id DESC LIMIT ?",
                              (since, before_id or MAX_SEQ, limit + 1)).fetchall()
        names = ("agent_id", "registered_domain", "first_utc", "last_utc", "alert_count", "max_severity")
        return [{"incident_id": f"i-{r[0]:06d}", **dict(zip(names, r[1:7])), "processes": json.loads(r[7])}
                for r in rows[:limit]], _cursor(rows, limit)

    def audit_rows(self, since: str, limit: int, before_id: int | None) -> tuple[list[dict[str, Any]], str | None]:
        with closing(self._connect()) as db:
            rows = db.execute("SELECT id, at_utc, actor, action, detail FROM audit_log WHERE at_utc >= ? AND id < ?"
                              " ORDER BY id DESC LIMIT ?", (since, before_id or MAX_SEQ, limit + 1)).fetchall()
        return [{"id": i, "at_utc": at, "actor": actor, "action": action, "detail": json.loads(detail)}
                for i, at, actor, action, detail in rows[:limit]], _cursor(rows, limit)

    def counts(self, since: str, bucket_s: int) -> tuple[int, list[tuple[int, str, int]]]:
        """(events received since then, [(bucket number since 1970, severity, alerts)])."""
        with closing(self._connect()) as db:
            events = db.execute("SELECT COUNT(*) FROM events WHERE received_utc >= ?", (since,)).fetchone()[0]
            alerts = db.execute("SELECT CAST(strftime('%s', created_utc) AS INTEGER) / ? AS bucket, severity, COUNT(*)"
                                " FROM alerts WHERE created_utc >= ? GROUP BY bucket, severity",
                                (bucket_s, since)).fetchall()
        return events, alerts

    def account(self, username: str) -> tuple[str, str] | None:
        """(role, password hash)"""
        with closing(self._connect()) as db:
            return db.execute("SELECT role, password_hash FROM users WHERE username = ?", (username,)).fetchone()

    def accounts(self) -> list[tuple[str, str]]:
        with closing(self._connect()) as db:
            return db.execute("SELECT username, role FROM users ORDER BY username").fetchall()

    def add_account(self, username: str, role: str, password_hash: str, now: str) -> None:
        with self._write, closing(self._connect()) as db, db:
            db.execute("INSERT INTO users VALUES (?, ?, ?)", (username, role, password_hash))
            _audit(db, now, "command line", "account_added", {"username": username, "role": role})

    def change_password(self, username: str, password_hash: str, now: str) -> None:
        with self._write, closing(self._connect()) as db, db:
            db.execute("UPDATE users SET password_hash = ? WHERE username = ?", (password_hash, username))
            db.execute("DELETE FROM sessions WHERE username = ?", (username,))
            _audit(db, now, "command line", "password_changed", {"username": username})

    def remove_account(self, username: str, now: str) -> None:
        with self._write, closing(self._connect()) as db, db:
            db.execute("DELETE FROM users WHERE username = ?", (username,))  # its sessions go with it
            _audit(db, now, "command line", "account_removed", {"username": username})

    def open_session(self, token_sha256: str, username: str, password_hash: str, now: str, oldest: str) -> bool:
        """False if the password was changed since it was checked. Also deletes sessions made before `oldest`."""
        with self._write, closing(self._connect()) as db, db:
            db.execute("DELETE FROM sessions WHERE created_utc < ?", (oldest,))
            added = db.execute("INSERT INTO sessions SELECT ?, username, ?, ? FROM users"
                               " WHERE username = ? AND password_hash = ?",
                               (token_sha256, now, now, username, password_hash)).rowcount
            if added:
                _audit(db, now, f"user:{username}", "login", {})
            return bool(added)

    def session(self, token_sha256: str, now: str, used_since: str, created_since: str) -> tuple[str, str] | None:
        """(username, role) of a session that is still valid. Notes that it was used."""
        with closing(self._connect()) as db:
            row = db.execute("SELECT username, role, last_used_utc FROM sessions JOIN users USING (username)"
                             " WHERE token_sha256 = ? AND last_used_utc >= ? AND created_utc >= ?",
                             (token_sha256, used_since, created_since)).fetchone()
        if row is None:
            return None
        if row[2][:16] != now[:16]:  # one write per minute is enough
            with self._write, closing(self._connect()) as db, db:
                db.execute("UPDATE sessions SET last_used_utc = ? WHERE token_sha256 = ?", (now, token_sha256))
        return row[:2]

    def close_session(self, token_sha256: str, now: str) -> None:
        with self._write, closing(self._connect()) as db, db:
            row = db.execute("DELETE FROM sessions WHERE token_sha256 = ? RETURNING username", (token_sha256,)).fetchone()
            if row:
                _audit(db, now, f"user:{row[0]}", "logout", {})


def _alert_id(number: int) -> str:
    return f"a-{number:06d}"


def _alert(number: int, body: str) -> dict[str, Any]:
    return {**json.loads(body), "alert_id": _alert_id(number)}


def _cursor(rows: list[Any], limit: int) -> str | None:
    return str(rows[limit - 1][0]) if len(rows) > limit else None
