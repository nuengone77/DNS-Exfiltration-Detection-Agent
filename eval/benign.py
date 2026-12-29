"""False alerts on ordinary use of the Windows VM (docs/experiment_plan.md section 3). Runs on the host.

    python -m eval.benign choose  --folder data/raw/benign_dev     picks v_min and f_min for M2, by the agreed rule
    python -m eval.benign measure --folder data/raw/benign_test    counts the false alerts of the frozen system, ONCE

A folder holds the exports and sessions.txt of lab/benign/record.ps1. Every event of a recording counts, also what
Windows asks by itself: leaving that out before is how L6 in docs/known_limitations.md came about.
Events go through the agent's reader and the server's Pipeline, so the results are those of the real system.
`choose` changes no settings; it prints the values for configs/detection.yaml. No allowlist is used.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from collections.abc import Iterator, Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from scipy.stats import chi2

from agent.sysmon import Unusable, split_records, to_event
from common.domain import wire_name
from common.schema import parse_utc
from detection.engine import Detector, DetectionConfigError, load_detector
from detection.pipeline import Pipeline
from features.window import WindowConfig, WindowStats, WindowTracker
from ml.lab_benign import Session, parse_sessions

ROOT = Path(__file__).resolve().parents[1]
V_MIN, F_MIN = (400, 800, 1600, 3200), (5, 10, 20)
HOURS_PER_ALERT = 8  # at most one false alert in this time
MIN_HOURS = 16
LOCAL_TIME = timezone(timedelta(hours=7))
BATCH = 5000


class BenignError(ValueError):
    pass


_EVENT_ID = re.compile(r"<EventID(?:\s[^>]*)?>(\d+)</EventID>")


def read_xml(path: Path) -> Iterator[tuple[int, str, str]]:
    """(record number, time, XML) of every event, without holding the whole file."""
    with open(path, "rb") as f:
        encoding = "utf-16" if f.read(2) in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    rest = ""
    with open(path, encoding=encoding) as f:
        while block := f.read(4_000_000):
            rest += block
            end = rest.rfind("</Event>")
            if end >= 0:
                end += len("</Event>")
                for r in split_records(rest[:end]):
                    yield r.id, r.created, r.xml
                rest = rest[end:]
    if "<Event>" in rest or "<Event " in rest:
        raise BenignError(f"{path.name} ends in the middle of an event")


def load(folder: Path) -> tuple[list[dict[str, Any]], list[Session], dict[str, Any]]:
    """Events in time order, the recordings, and what was found."""
    files = sorted(folder.glob("*.xml"))
    if not files or not (folder / "sessions.txt").is_file():
        raise BenignError(f"{folder} needs sessions.txt and at least one .xml export")
    sessions = parse_sessions((folder / "sessions.txt").read_text(encoding="utf-8-sig"))
    ordered = sorted(sessions, key=lambda s: s.start_utc)
    if not sessions or any(a.end_utc > b.start_utc for a, b in zip(ordered, ordered[1:])):
        raise BenignError("sessions.txt: no recording, or two at the same time")
    seen: set[tuple[int, str]] = set()  # exports may overlap
    events, unusable, outside = [], 0, 0
    others: Counter[str] = Counter()  # Event ID 1 and 3, for the rules on programs
    for path in files:
        for number, created, xml in read_xml(path):
            if (number, created) in seen:
                continue
            seen.add((number, created))
            if (kind := _EVENT_ID.search(xml)) and kind[1] in ("1", "3"):
                others[kind[1]] += 1
                continue
            try:
                event = to_event(xml, "benign", len(events) + 1)
            except Unusable:
                unusable += 1
                continue
            at = parse_utc(event["ts_utc"])
            if not any(s.start_utc <= at <= s.end_utc for s in sessions):
                outside += 1
                continue
            events.append(event)
    if any(e["dns"]["qname"].lower().rstrip(".").endswith(".test") for e in events):
        raise BenignError("there are .test names: lab or attack programs ran during the recording")
    for s in ordered:
        if not any(s.start_utc <= parse_utc(e["ts_utc"]) <= s.end_utc for e in events):
            raise BenignError(f"no event during recording {s.idx}: is an export missing?")
    events.sort(key=lambda e: e["ts_utc"])
    return events, ordered, {
        "hours": sum((s.end_utc - s.start_utc).total_seconds() for s in sessions) / 3600,
        "days": sorted({f"{t.astimezone(LOCAL_TIME):%Y-%m-%d}" for s in sessions for t in (s.start_utc, s.end_utc)}),
        "recordings": len(sessions), "events": len(events), "events_unusable": unusable, "events_outside_recordings": outside,
        "other_events": {f"eid{k}": others[k] for k in ("1", "3")},
        "sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in [*files, folder / "sessions.txt"]}}


def windows(events: Sequence[dict[str, Any]], detector: Detector) -> list[WindowStats]:
    """V and F of every window, with nothing capped."""
    config = WindowConfig(t_med=detector.t_med, windows_s=detector.window_config.windows_s, v_min=1, f_min=1,
                          max_names_per_window=None, max_names_per_agent=None)
    tracker, judge = WindowTracker(config), Pipeline(detector).judge
    for i in range(0, len(events), BATCH):
        part = events[i:i + BATCH]
        for event, verdict in zip(part, judge(part), strict=True):
            if verdict is not None:
                tracker.add("benign", wire_name(event["dns"]["qname"]), parse_utc(event["ts_utc"]).timestamp(), verdict.p_exfil)
    return list(tracker.stats())


def choose(found: Sequence[WindowStats], hours: float) -> dict[str, Any]:
    """The smallest limits within the budget. None fits: the largest, marked as not within it."""
    def within(count: int) -> bool:
        return count * HOURS_PER_ALERT <= hours

    # M2 raises one alert per domain and window, so windows at the limit are alerts.
    v_counts = {v: sum(w.volume >= v for w in found) for v in V_MIN}
    v_min = next((v for v in V_MIN if within(v_counts[v])), V_MIN[-1])
    f_counts = {f: sum(w.volume >= v_min and w.flagged >= f for w in found) for f in F_MIN}
    f_min = next((f for f in F_MIN if within(f_counts[f])), F_MIN[-1])
    return {"v_min": v_min, "v_within_budget": within(v_counts[v_min]), "alerts_by_v_min": v_counts,
            "f_min": f_min, "f_within_budget": within(f_counts[f_min]), "high_level_by_f_min": f_counts}


def replay(events: Sequence[dict[str, Any]], detector: Detector) -> list[dict[str, Any]]:
    """The alerts the server would have raised."""
    pipeline, alerts = Pipeline(detector), []
    for i in range(0, len(events), BATCH):
        part = events[i:i + BATCH]
        now = parse_utc(part[-1]["ts_utc"])
        alerts += pipeline.apply(part, pipeline.judge(part), now)
        pipeline.expire(now)
    if pipeline.evicted_windows:
        raise BenignError("windows were lost to the memory limit: the count would be too low")
    return alerts


def rate(count: int, hours: float) -> dict[str, float]:
    """Per 8 hours, with an exact 95% Poisson interval. Alerts come in groups, so the true interval is wider."""
    unit = HOURS_PER_ALERT / hours
    low = float(chi2.ppf(0.025, 2 * count)) / 2 if count else 0.0
    return {"count": count, "per_8h": count * unit, "low": low * unit, "high": float(chi2.ppf(0.975, 2 * count + 2)) / 2 * unit}


def summary(alerts: Sequence[dict[str, Any]], events: int, hours: float) -> dict[str, Any]:
    query = [a for a in alerts if a["kind"] == "query"]
    return {"M1": rate(len(query), hours), "M2": rate(len(alerts) - len(query), hours), "M1_or_M2": rate(len(alerts), hours),
            "M1_high": rate(sum(a["severity"] == "HIGH" for a in query), hours),
            "M1_share_of_events": len(query) / events,
            "M1_different_names": len({a["qname"].lower() for a in query}),
            "domains": Counter(a["registered_domain"] for a in alerts).most_common(20)}


def save(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "x", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, indent=1)
        f.write("\n")


def main(arguments: list[str] | None = None, root: Path = ROOT, detector: Detector | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m eval.benign", description="False alerts on ordinary use")
    parser.add_argument("what", choices=("choose", "measure"))
    parser.add_argument("--folder", type=Path, required=True)
    parser.add_argument("--rehearsal", action="store_true", help="choose only: any amount of data, saves nothing")
    args = parser.parse_args(arguments)
    choice_file, result_file = root / "results" / "benign_dev" / "m2_choice.json", root / "results" / "benign_test" / "false_alerts.json"
    try:
        if args.what == "measure" and args.rehearsal:
            raise BenignError("a measurement has no rehearsal: the test recordings are used once")
        target = choice_file if args.what == "choose" else result_file
        if target.exists() and not args.rehearsal:
            raise BenignError(f"already done, see {target}")
        detector = detector or load_detector(root / "configs" / "detection.yaml", root)
        if detector.allowlist:
            raise BenignError("the settings have an allowlist: this count is made without one")
        choice = json.loads(choice_file.read_text(encoding="utf-8")) if args.what == "measure" else {}
        events, _, about = load(args.folder)
        hours = about["hours"]
        print(f"{about['events']} events in {hours:.1f} hours on {', '.join(about['days'])}; not usable {about['events_unusable']}, "
              f"outside the recordings {about['events_outside_recordings']}")
        if hours < MIN_HOURS and not args.rehearsal:
            raise BenignError(f"the plan asks for {MIN_HOURS} hours")
        about["scoring"] = detector.scoring
        if args.what == "choose":
            found = windows(events, detector)
            result = choose(found, hours)
            for v, n in result["alerts_by_v_min"].items():
                print(f"  v_min {v:5}: {n} false alerts of M2")
            for f, n in result["high_level_by_f_min"].items():
                print(f"  f_min {f:5}: {n} at the rule's HIGH level, with v_min {result['v_min']}")
            top = sorted(found, key=lambda w: -w.volume)[:10]
            print("largest windows: " + "; ".join(f"{w.registered_domain} {w.window_s} s V={w.volume} F={w.flagged}" for w in top))
            print(f"CHOSEN  v_min: {result['v_min']}  f_min: {result['f_min']}" +
                  ("" if result["v_within_budget"] and result["f_within_budget"] else "  NOT within one false alert per 8 hours"))
            if args.rehearsal:
                print("Rehearsal: nothing saved. Do not use these values.")
                return 0
            save(choice_file, {**about, **result, "largest": [[w.registered_domain, w.window_s, w.volume, w.flagged] for w in top]})
            print(f"Saved: {choice_file}\nPut both values into configs/detection.yaml.")
            return 0
        config = detector.window_config
        if (config.v_min, config.f_min, config.high_enabled) != (choice["v_min"], choice["f_min"], False):
            raise BenignError("configs/detection.yaml does not have the chosen v_min and f_min, or M2 HIGH is on")
        if choice["scoring"]["model_sha256"] != detector.scoring["model_sha256"]:
            raise BenignError("the model is not the one the limits were chosen with")
        if both := set(choice["days"]) & set(about["days"]):
            raise BenignError(f"dev and test share a day: {', '.join(sorted(both))}")
        result = summary(replay(events, detector), about["events"], hours)
        save(result_file, {**about, **result})  # before showing it: whoever saw the result has used the data
        for name in ("M1", "M2", "M1_or_M2", "M1_high"):
            r = result[name]
            print(f"{name:9} {r['count']} false alerts, {r['per_8h']:.2f} per 8 hours (95%: {r['low']:.2f} to {r['high']:.2f})")
        print(f"Saved: {result_file}")
        return 0
    except (BenignError, DetectionConfigError, OSError, ValueError, KeyError) as e:
        print(f"NOT DONE: {e or type(e).__name__}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
