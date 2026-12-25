"""One Sysmon Event ID 22, as XML, to the event of the contract (section 1).

Field mapping confirmed by the students on 2026-12-23: docs/reports/AG-1_sysmon_fields.md.
Everything not named here is dropped on the spot: the DNS answer, the user, the computer (C1, C2, F1.7).
"""

from __future__ import annotations

import re
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime
from typing import Any

SCHEMA_VERSION, SOURCE = "2.0", "sysmon_eid22"
MAX_QNAME, MAX_PATH, MAX_NAME, MAX_STATUS = 253, 1024, 255, 32

_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_UNKNOWN = {"<unknown process>", "-", ""}
_PROFILE = re.compile(r"(\\(?:Users|Documents and Settings)\\)(?!(?:Public|<USER>)(?:\\|$))[^\\]+", re.I)
_RECORD = re.compile(r"<EventRecordID>(\d+)</EventRecordID>")
_CREATED = re.compile(r"<TimeCreated SystemTime=['\"]([^'\"]+)['\"]")
# Characters XML 1.0 forbids, plain or as a reference. One in a name would make the whole event unreadable.
_BAD_CHAR = re.compile("[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")
_REFERENCE = re.compile(r"&#(x[0-9A-Fa-f]+|\d+);")


@dataclass(frozen=True)
class Record:
    """One entry of the event log. `id` and `created` find it again; they stay on this machine."""
    id: int
    created: str
    xml: str


class Unusable(ValueError):
    """The contract has no way to say this event. The message never contains event data."""


def split_records(text: str) -> list[Record]:
    """wevtutil prints the events one after the other, without a root element."""
    records = []
    for part in re.findall(r"<Event[ >].*?</Event>", text, re.S):
        number, created = _RECORD.search(part), _CREATED.search(part)
        if not number or not created:
            raise ValueError("an event without a record number or time")
        records.append(Record(int(number[1]), created[1], part))
    return records


def _clean(xml: str) -> str:
    def keep(m: re.Match[str]) -> str:
        code = int(m[1][1:], 16) if m[1][0] == "x" else int(m[1])
        return "\ufffd" if code > 0x10FFFF or _BAD_CHAR.match(chr(code)) else m[0]
    return _REFERENCE.sub(keep, _BAD_CHAR.sub("\ufffd", xml))


def hide_user(path: str, account: str | None) -> str:
    """C:\\Users\\somebody\\x -> C:\\Users\\<USER>\\x, and the account name wherever it is a folder of the path."""
    path = _PROFILE.sub(lambda m: m[1] + "<USER>", path)
    name = (account or "").rpartition("\\")[2].lower()
    if name in ("", "-", "system", "local service", "network service"):
        return path
    *folders, file = path.split("\\")
    return "\\".join([*("<USER>" if f.lower() == name else f for f in folders), file])


def to_event(xml: str, agent_id: str, seq: int) -> dict[str, Any]:
    try:
        root = ET.fromstring(_clean(xml))
    except ET.ParseError:
        raise Unusable("not readable as XML") from None
    if root.findtext(f"{_NS}System/{_NS}EventID") != "22":
        raise Unusable("not Event ID 22")
    data = {d.get("Name"): d.text or "" for d in root.iter(f"{_NS}Data")}
    try:
        moment = datetime.strptime(data["UtcTime"], "%Y-%m-%d %H:%M:%S.%f")
    except (KeyError, ValueError):
        raise Unusable("no usable time") from None
    qname = data.get("QueryName", "")
    if not 1 <= len(qname) <= MAX_QNAME:
        raise Unusable("name is empty or longer than 253 characters")
    status = data.get("QueryStatus", "")
    return {
        "schema_version": SCHEMA_VERSION, "event_id": str(uuid.uuid4()), "agent_id": agent_id, "seq": seq,
        "ts_utc": moment.isoformat(timespec="milliseconds") + "Z", "source": SOURCE,
        "dns": {"qname": qname, "qtype": None, "status": None if status in ("", "-") else status[:MAX_STATUS]},
        "process": _process(data),
        "pf": {"decision": "pass", "rule": None},  # the rules come with AG-6; until then everything is sent
    }


def _process(data: dict[str | None, str]) -> dict[str, Any] | None:
    image, pid = data.get("Image", ""), data.get("ProcessId", "")
    if image in _UNKNOWN or not re.fullmatch(r"[0-9]{1,10}", pid) or int(pid) > 0xFFFFFFFF:
        return None
    path = hide_user(image, data.get("User"))
    return {"pid": int(pid), "guid": data.get("ProcessGuid", "")[:64] or None, "image_path": path[:MAX_PATH],
            "name": path.rpartition("\\")[2][:MAX_NAME], "sha256": None}
