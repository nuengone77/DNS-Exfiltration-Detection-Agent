"""Contract validation. The JSON files in contract/schemas/ are the source of truth.

Used by the server and the tests. The Windows agent does not need jsonschema: it builds
events itself, and its tests check them with this module.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

SCHEMA_DIR = Path(__file__).resolve().parents[1] / "contract" / "schemas"
SCHEMA_VERSION = "2.0"
MAX_QNAME = 253


@lru_cache(maxsize=1)
def _schemas() -> dict[str, Any]:
    return {p.name: json.loads(p.read_text(encoding="utf-8")) for p in SCHEMA_DIR.glob("*.json")}


@lru_cache(maxsize=None)
def validator(name: str) -> Draft202012Validator:
    """`name` is "event", "batch", "heartbeat", "alert" or "api#<definition>"."""
    file, _, definition = name.partition("#")
    schemas = _schemas()
    uri = f"{file}.schema.json"
    if uri not in schemas or (definition and definition not in schemas[uri]["$defs"]):
        raise KeyError(name)
    registry = Registry().with_resources(
        (key, Resource.from_contents(value)) for key, value in schemas.items())
    ref = f"{uri}#/$defs/{definition}" if definition else uri
    return Draft202012Validator({"$ref": ref}, registry=registry)


def first_error(name: str, value: Any) -> str | None:
    """Where the value breaks the schema, or None. Never repeats the value itself (C8)."""
    error = next(validator(name).iter_errors(value), None)
    if error is None:
        return None
    where = "/".join(str(p) for p in error.absolute_path) or "(top level)"
    return f"{where}: fails '{error.validator}'"


def parse_utc(text: str) -> datetime:
    """Contract timestamp -> aware datetime. Raises ValueError for impossible dates."""
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def format_utc(moment: datetime) -> str:
    # Not strftime: on Linux it does not pad years below 1000.
    return moment.astimezone(timezone.utc).replace(tzinfo=None).isoformat(timespec="milliseconds") + "Z"


def event_reject_reason(event: Any, agent_id: str) -> str | None:
    """None if the server may accept this event, else a contract section 3 reason."""
    if not isinstance(event, dict):
        return "schema_invalid"
    if event.get("schema_version") != SCHEMA_VERSION:
        return "unknown_schema_version"
    dns = event.get("dns")
    qname = dns.get("qname") if isinstance(dns, dict) else None
    if isinstance(qname, str) and len(qname) > MAX_QNAME:
        return "qname_too_long"
    if first_error("event", event) is not None:
        # Tell a bad timestamp apart from other problems.
        errors = {tuple(e.absolute_path) for e in validator("event").iter_errors(event)}
        return "bad_timestamp" if errors == {("ts_utc",)} else "schema_invalid"
    try:
        parse_utc(event["ts_utc"])
    except ValueError:
        return "bad_timestamp"
    try:  # a lone surrogate is valid JSON but cannot be stored or sent as UTF-8
        json.dumps(event, ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError:
        return "schema_invalid"
    return None if event["agent_id"] == agent_id else "agent_id_mismatch"
