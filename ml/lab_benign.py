"""Loader for the lab BENIGN Sysmon Event ID 22 export (DECISIONS 2026-12-07: lab data
for training = benign only).

Input
- One XML export of Event ID 22 (UTF-16 LE with BOM, root <Events>, Sysmon event
  namespace), e.g. data/raw/lab_benign/benign_20261214_1809.xml.
- data/raw/lab_benign/sessions.txt: lines `start <ISO time+07:00> <label> ...` and
  `end <ISO time> <label> ...`, paired in file order.

What it does
- Streams the XML with xml.etree.ElementTree.iterparse on the binary file (expat
  decodes UTF-16 itself) and clears every <Event> after reading it, so the decoded
  text is never held in memory as a whole.
- Reads ONLY QueryName, UtcTime, QueryStatus and Image. QueryResults, User,
  Computer, ProcessGuid/Id are never read into the table (contract section 1, C1/C2).
  Image is reduced to its file name (e.g. msedge.exe) and kept as a provenance
  column `meta_image_name`; it is NEVER a model input (contract 0.4 / 7.2).
- Keeps an event only if UtcTime lies inside a recorded session window
  [start - 5 s, end + 30 s]. Events outside every window are background traffic:
  they are dropped and counted.
- Normalizes with common.domain.split_qname (contract 7.1) and keeps a qname only if
  it is "usable": contains a dot, has a non-empty sub, and does not end in
  .local/.arpa/.lan/.home. All QueryStatus values are kept and recorded.
- De-duplicates by qname (first occurrence wins; n_events and all statuses kept).

Output (CLI): data/processed/lab_benign_queries.parquet + lab_benign_manifest.json.

    .venv/Scripts/python -m ml.lab_benign \
        --xml data/raw/lab_benign/benign_20261214_1809.xml \
        --sessions data/raw/lab_benign/sessions.txt
"""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import re
import sys
import time
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import NamedTuple

from common.domain import split_qname

LOADER_VERSION = "lab1-1"
SOURCE_NAME = "lab_benign"
EVENT_NS = "http://schemas.microsoft.com/win/2004/08/events/event"
_EVENT_TAG = f"{{{EVENT_NS}}}Event"
_DATA_TAG = f"{{{EVENT_NS}}}Data"
_EVENTID_TAG = f"{{{EVENT_NS}}}EventID"
WANTED_FIELDS = ("UtcTime", "QueryName", "QueryStatus", "Image")

PRE_PAD = timedelta(seconds=5)
POST_PAD = timedelta(seconds=30)
LOCAL_SUFFIXES = (".local", ".arpa", ".lan", ".home")

DEFAULT_XML = Path("data/raw/lab_benign/benign_20261214_1809.xml")
DEFAULT_SESSIONS = Path("data/raw/lab_benign/sessions.txt")
DEFAULT_OUT = Path("data/processed/lab_benign_queries.parquet")

_LABEL_OK = re.compile(r"^[A-Za-z0-9_.-]+$")


class Session(NamedTuple):
    idx: int            # 1-based, file order
    label: str          # clean label used in the table
    raw_label: str      # label as written in sessions.txt
    start_utc: datetime
    end_utc: datetime


class Event(NamedTuple):
    utc_time: datetime
    query_name: str
    query_status: str
    image_name: str


# ---------------------------------------------------------------- sessions
def _parse_iso(s: str) -> datetime:
    """ISO time with offset and up to 7 fractional digits (PowerShell 'o' format)."""
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?([+-]\d{2}:\d{2}|Z)$", s)
    if not m:
        raise ValueError(f"bad ISO time: {s!r}")
    base, frac, off = m.groups()
    frac = (frac or "0")[:6].ljust(6, "0")
    off = "+00:00" if off == "Z" else off
    return datetime.fromisoformat(f"{base}.{frac}{off}").astimezone(timezone.utc)


def parse_sessions(text: str) -> list[Session]:
    """Pair `start`/`end` lines in file order. A label that is not plain ASCII
    (e.g. a garbled '???1-...') becomes `session<NN>_unlabeled`; the raw text is kept."""
    sessions: list[Session] = []
    open_start: tuple[datetime, str] | None = None
    for ln, line in enumerate(text.splitlines(), 1):
        parts = line.split()
        if not parts:
            continue
        kind = parts[0]
        if kind not in ("start", "end") or len(parts) < 2:
            raise ValueError(f"sessions line {ln}: expected 'start|end <time> <label>': {line!r}")
        ts = _parse_iso(parts[1])
        raw_label = parts[2] if len(parts) > 2 else ""
        if kind == "start":
            if open_start is not None:
                raise ValueError(f"sessions line {ln}: start without end for previous session")
            open_start = (ts, raw_label)
        else:
            if open_start is None:
                raise ValueError(f"sessions line {ln}: end without start")
            s_ts, s_label = open_start
            if ts < s_ts:
                raise ValueError(f"sessions line {ln}: end before start")
            idx = len(sessions) + 1
            label = s_label if _LABEL_OK.match(s_label) else f"session{idx:02d}_unlabeled"
            sessions.append(Session(idx, label, s_label, s_ts, ts))
            open_start = None
    if open_start is not None:
        raise ValueError("sessions file ends with an unmatched start")
    return sessions


class SessionIndex:
    """Find the session of a UTC time. Core interval [start, end] wins; otherwise the
    earliest session whose padded window [start-5s, end+30s] contains the time."""

    def __init__(self, sessions: list[Session], pre: timedelta = PRE_PAD, post: timedelta = POST_PAD):
        self.sessions = sorted(sessions, key=lambda s: s.start_utc)
        self.pre, self.post = pre, post
        self._starts = [s.start_utc - pre for s in self.sessions]

    def find(self, t: datetime) -> Session | None:
        hi = bisect.bisect_right(self._starts, t)
        cands = [s for s in self.sessions[:hi] if s.start_utc - self.pre <= t <= s.end_utc + self.post]
        if not cands:
            return None
        core = [s for s in cands if s.start_utc <= t <= s.end_utc]
        return (core or cands)[0]


# ---------------------------------------------------------------- XML stream
def _parse_utc(s: str) -> datetime:
    # Sysmon UtcTime: "YYYY-MM-DD HH:MM:SS.fff" in UTC
    return datetime.strptime(s.strip(), "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)


def _image_name(image: str) -> str:
    """File name only (drops the folder, which contains the Windows user name)."""
    image = (image or "").strip()
    return image.replace("/", "\\").rsplit("\\", 1)[-1] if image else ""


def iter_events(xml_path: Path, stats: Counter | None = None) -> Iterator[Event]:
    """Stream Event ID 22 records. Only the four WANTED_FIELDS are read."""
    stats = stats if stats is not None else Counter()
    with open(xml_path, "rb") as fh:
        ctx = ET.iterparse(fh, events=("start", "end"))
        root = None
        for ev, elem in ctx:
            if ev == "start":
                if root is None:
                    root = elem
                continue
            if elem.tag != _EVENT_TAG:
                continue
            stats["events_total"] += 1
            eid = elem.find(f"./{{{EVENT_NS}}}System/{_EVENTID_TAG}")
            if eid is None or (eid.text or "").strip() != "22":
                stats["events_not_eid22"] += 1
                elem.clear()
                continue
            fields: dict[str, str] = {}
            for d in elem.iter(_DATA_TAG):
                name = d.get("Name")
                if name in WANTED_FIELDS:
                    fields[name] = d.text or ""
            elem.clear()
            if root is not None:
                root.clear()  # drop references to processed events
            if not fields.get("UtcTime"):
                stats["events_no_utctime"] += 1
                continue
            yield Event(_parse_utc(fields["UtcTime"]), fields.get("QueryName", "") or "",
                        (fields.get("QueryStatus", "") or "").strip(), _image_name(fields.get("Image", "")))


# ---------------------------------------------------------------- filter
def usable_reason(qname_raw: str) -> tuple[str | None, object]:
    """Return (None, SplitName) if usable, else (reason, None)."""
    if not qname_raw or not qname_raw.strip():
        return "empty_qname", None
    sp = split_qname(qname_raw)
    q = sp.qname
    if "." not in q:
        return "no_dot", None
    if q.endswith(LOCAL_SUFFIXES) or q in {s.lstrip(".") for s in LOCAL_SUFFIXES}:
        return "local_suffix", None
    if sp.sub == "":
        return "empty_sub", None
    return None, sp


def _non_ascii(s: str) -> bool:
    return any(not (0x21 <= ord(c) <= 0x7E) for c in s)


def build_table(xml_path: Path, sessions: list[Session], log=None):
    """Return (DataFrame, stats dict). One row per unique usable in-session qname."""
    import pandas as pd

    idx = SessionIndex(sessions)
    stats: Counter = Counter()
    per_session_events: Counter = Counter()
    status_in_session: Counter = Counter()
    drop_reason: Counter = Counter()
    # all-events (no session filter) cross-check counters
    all_usable: set[str] = set()
    all_reason: Counter = Counter()
    rows: dict[str, dict] = {}
    t0 = time.perf_counter()
    for i, e in enumerate(iter_events(xml_path, stats)):
        reason, sp = usable_reason(e.query_name)
        if reason is None:
            all_usable.add(sp.qname)
        else:
            all_reason[reason] += 1
        s = idx.find(e.utc_time)
        if s is None:
            stats["events_outside_sessions"] += 1
            continue
        stats["events_in_sessions"] += 1
        per_session_events[s.label] += 1
        status_in_session[e.query_status] += 1
        if reason is not None:
            drop_reason[reason] += 1
            continue
        r = rows.get(sp.qname)
        if r is None:
            rows[sp.qname] = {
                "qname": sp.qname, "registered_domain": sp.registered_domain, "sub": sp.sub,
                "label": 0, "source": SOURCE_NAME, "meta_session": s.label,
                "first_ts_utc": e.utc_time, "n_events": 1, "query_status": e.query_status,
                "statuses": {e.query_status}, "meta_image_name": e.image_name,
                "has_non_ascii": _non_ascii(sp.qname),
            }
        else:
            r["n_events"] += 1
            r["statuses"].add(e.query_status)
        if log and i and i % 50000 == 0:
            log(f"  {i} events, {time.perf_counter() - t0:.1f}s")
    for r in rows.values():
        r["statuses"] = ",".join(sorted(r["statuses"]))
    cols = ["qname", "registered_domain", "sub", "label", "source", "meta_session", "first_ts_utc",
            "n_events", "query_status", "statuses", "meta_image_name", "has_non_ascii"]
    df = pd.DataFrame(list(rows.values()), columns=cols)
    if len(df):
        df = df.sort_values(["first_ts_utc", "qname"], kind="mergesort").reset_index(drop=True)
        df["label"] = df["label"].astype("int8")
        df["first_ts_utc"] = pd.to_datetime(df["first_ts_utc"], utc=True)
    all_list = sorted(all_usable)
    st = {
        "events_total": stats["events_total"],
        "events_not_eid22": stats["events_not_eid22"],
        "events_no_utctime": stats["events_no_utctime"],
        "events_in_sessions": stats["events_in_sessions"],
        "events_outside_sessions_background_excluded": stats["events_outside_sessions"],
        "events_in_sessions_by_session": dict(per_session_events),
        "query_status_in_sessions": dict(status_in_session),
        "in_session_events_dropped_by_reason": dict(drop_reason),
        "unique_usable_qnames_in_sessions": int(len(df)),
        "unique_usable_qnames_in_sessions_sub_not_www": int((df["sub"] != "www").sum()) if len(df) else 0,
        "registered_domains_in_sessions": int(df["registered_domain"].nunique()) if len(df) else 0,
        "rows_has_non_ascii": int(df["has_non_ascii"].sum()) if len(df) else 0,
        "unique_qnames_by_first_session": df["meta_session"].value_counts().to_dict() if len(df) else {},
        "cross_check_all_events_no_session_filter": {
            "unique_usable_qnames": len(all_list),
            "sub_not_www": sum(1 for q in all_list if split_qname(q).sub != "www"),
            "registered_domains": len({split_qname(q).registered_domain for q in all_list}),
            "events_dropped_by_reason": dict(all_reason),
        },
        "seconds": round(time.perf_counter() - t0, 1),
    }
    return df, st


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def main(argv: list[str] | None = None) -> int:
    import pandas as pd

    ap = argparse.ArgumentParser(description="Load lab benign Sysmon EID 22 XML into Parquet")
    ap.add_argument("--xml", type=Path, default=DEFAULT_XML)
    ap.add_argument("--sessions", type=Path, default=DEFAULT_SESSIONS)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = ap.parse_args(argv)

    sessions = parse_sessions(args.sessions.read_text(encoding="ascii", errors="replace"))
    df, st = build_table(args.xml, sessions, log=lambda m: print(m, file=sys.stderr))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(args.out, index=False)
    here = Path(__file__).resolve().parent.parent
    manifest = {
        "source": SOURCE_NAME,
        "loader_version": LOADER_VERSION,
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "input": {"xml": args.xml.as_posix(), "xml_sha256": _sha256(args.xml),
                  "xml_bytes": args.xml.stat().st_size,
                  "sessions": args.sessions.as_posix(), "sessions_sha256": _sha256(args.sessions)},
        "sessions": [{"idx": s.idx, "label": s.label, "raw_label": s.raw_label,
                      "start_utc": s.start_utc.isoformat(), "end_utc": s.end_utc.isoformat()}
                     for s in sessions],
        "rules": {
            "window": "keep event if start-5s <= UtcTime <= end+30s of a recorded session",
            "usable": "qname contains a dot, sub != '', not ending in .local/.arpa/.lan/.home",
            "normalization": "common.domain.split_qname (contract 7.1)",
            "dedupe": "by qname; first occurrence kept; n_events and all statuses recorded",
            "fields_read": list(WANTED_FIELDS),
            "image": "file name only, provenance column meta_image_name; NEVER a model input",
            "license": "own lab data (dedicated lab VM, no personal accounts); not redistributed",
        },
        "counts": st,
        "output": {"path": args.out.as_posix(), "sha256": _sha256(args.out), "rows": int(len(df))},
        "source_sha256": {p: _sha256(here / p) for p in ("ml/lab_benign.py", "common/domain.py")},
        "versions": {"python": sys.version.split()[0], "pandas": pd.__version__},
    }
    man = args.out.with_name("lab_benign_manifest.json")
    man.write_text(json.dumps(manifest, indent=1, default=str), encoding="utf-8")
    print(json.dumps({"counts": st, "output": manifest["output"]}, indent=1, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
