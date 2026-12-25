"""Ground truth of the lab sessions: data/sessions.yaml (docs/plan_latest.md 9.5). Records are only ever added."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

REQUIRED = {"session_id", "kind", "scenario", "tool", "split", "agent_id", "process", "registered_domain", "start_utc",
            "end_utc", "params", "rate_class", "seed"}


class SessionError(ValueError):
    pass


def read_sessions(path: Path) -> list[dict[str, Any]]:
    try:
        found = yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else None
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        raise SessionError(f"{path} is unreadable or not valid YAML") from None
    if found is None:
        return []
    if not isinstance(found, list) or not all(isinstance(r, dict) and "session_id" in r for r in found):
        raise SessionError(f"{path} is not a list of sessions")
    return found


def add_session(path: Path, record: dict[str, Any]) -> None:
    if missing := REQUIRED - set(record):
        raise SessionError(f"missing: {', '.join(sorted(missing))}")
    if record["kind"] not in ("attack", "benign") or record["split"] not in ("dev", "test"):
        raise SessionError("kind must be attack or benign, split must be dev or test")
    if record["end_utc"] < record["start_utc"]:
        raise SessionError("the session ends before it starts")
    if any(r["session_id"] == record["session_id"] for r in read_sessions(path)):
        raise SessionError(f"{record['session_id']} is already in {path}")
    text = yaml.safe_dump([record], sort_keys=False, allow_unicode=True, width=1000)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a+b") as f:
        if f.tell():  # a last line without its end would swallow the new record
            f.seek(-1, 2)
            if f.read(1) != b"\n":
                text = "\n" + text
        f.write(text.encode("utf-8"))
