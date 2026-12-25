"""Events in, alert objects out: per-query model (M1) plus the time-window rule (M2).

The server and the offline replay must both use Pipeline, so their results are the same.
Names are judged, grouped and compared by their bytes on the wire (wire_name) and shown as the agent sent them.
It does no I/O. Process data is copied into alerts for display and never reaches a verdict.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from typing import Any

from common.domain import normalize_qname, wire_name
from common.schema import format_utc, parse_utc
from detection.engine import Detector, Verdict
from features.window import WindowAlert

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_TRIAGE = {"by": None, "at": None, "note": None}


class Pipeline:
    """Keeps the open M2 windows in memory. One instance per stream of events."""

    def __init__(self, detector: Detector) -> None:
        self._detector = detector
        self._windows = detector.new_windows()
        self.idle_s = 2 * max(self._windows.config.windows_s)

    def judge(self, events: Sequence[dict[str, Any]]) -> list[Verdict | None]:
        """Pure: changes nothing, so it can be repeated after a failure."""
        return self._detector.judge([wire_name(e["dns"]["qname"]) for e in events])

    def apply(self, events: Sequence[dict[str, Any]], verdicts: Sequence[Verdict | None],
              now: datetime) -> list[dict[str, Any]]:
        """Alerts without alert_id. `now` is the caller's clock, not event time."""
        alerts = []
        for event, verdict in zip(events, verdicts, strict=True):
            if verdict is None:  # no subdomain, so nothing to judge
                continue
            if verdict.severity is not None:
                alerts.append(self._query_alert(event, verdict, now))
            process = event["process"]
            for crossed in self._windows.add(
                    event["agent_id"], wire_name(event["dns"]["qname"]), (parse_utc(event["ts_utc"]) - _EPOCH).total_seconds(),
                    verdict.p_exfil, process and process["name"], now.timestamp(),
                    shown=normalize_qname(event["dns"]["qname"])):
                alerts.append(self._window_alert(crossed, now))
        return alerts

    def expire(self, now: datetime) -> None:
        self._windows.expire(now.timestamp(), self.idle_s)

    @property
    def evicted_windows(self) -> dict[str, int]:
        """Windows lost to the per-agent memory cap. Not zero = M2 results for that agent are incomplete."""
        return self._windows.evicted_windows

    def _query_alert(self, event: dict[str, Any], verdict: Verdict, now: datetime) -> dict[str, Any]:
        process = event["process"]
        return {
            "kind": "query", "created_utc": format_utc(now), "severity": verdict.severity, "status": "new",
            "agent_id": event["agent_id"], "event_id": event["event_id"], "qname": event["dns"]["qname"],
            "registered_domain": verdict.registered_domain, "p_exfil": verdict.p_exfil,
            "allowlisted": verdict.allowlisted, "top_features": verdict.top_features, "window": None,
            "scoring": self._detector.scoring,
            "source_process": process and {**{k: process[k] for k in ("pid", "guid", "name", "image_path")},
                                           "tags": []},
            "triage": dict(_TRIAGE),
        }

    def _window_alert(self, crossed: WindowAlert, now: datetime) -> dict[str, Any]:
        s = crossed.stats
        return {
            "kind": "window", "created_utc": format_utc(now), "severity": crossed.severity, "status": "new",
            "agent_id": s.agent_id, "event_id": None, "qname": None, "registered_domain": s.registered_domain,
            "p_exfil": None, "allowlisted": s.allowlisted, "top_features": None,
            "window": {"window_s": s.window_s, "start_utc": format_utc(_EPOCH + timedelta(seconds=s.window_start)),
                       "volume": s.volume, "flagged": s.flagged, "level": s.level, "truncated": s.truncated,
                       "example_qnames": list(crossed.example_qnames), "processes": list(crossed.processes)},
            "scoring": {**self._detector.scoring, "scorer": "window_rule"},
            "source_process": None, "triage": dict(_TRIAGE),
        }
