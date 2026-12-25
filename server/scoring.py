"""Background scoring (V-5). Saving events never waits for the model.

One thread takes saved events that have no score yet, oldest first, and writes their alerts.
The same path therefore covers normal work, events left over from a crash, and events that
arrived while the model was not working.

Limits: a Python thread cannot be stopped from outside. If the model hangs, the state becomes
"unavailable" after `timeout_s`, events keep being saved, and a restart scores them.
Use one server process per database.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta
from typing import Any

from common.schema import format_utc
from detection.engine import Detector
from detection.pipeline import Pipeline
from server.store import Store

log = logging.getLogger("server.scoring")

CHUNK = 500
MAX_REBUILD_EVENTS = 200_000
MAX_RETRY_S = 60.0
PROBE = "probe.example.com"


class ScoringWorker:
    def __init__(self, store: Store, detector: Detector | None, now: Callable[[], datetime],
                 timeout_s: float = 10, retry_s: float = 1, not_started: str = "detection is not started") -> None:
        self._store, self._detector, self._now = store, detector, now
        self._timeout_s, self._first_retry_s, self._not_started = timeout_s, retry_s, not_started
        self._pipeline: Pipeline | None = None  # None = windows must be rebuilt from the database
        self._error: str | None = None
        self._busy_since: float | None = None
        self._noted = False
        self._note_lock = threading.Lock()
        self._evictions_noted: dict[str, int] = {}
        self._wake, self._stop = threading.Event(), threading.Event()
        self._thread = threading.Thread(target=self._run, name="scoring", daemon=True)

    def start(self) -> None:
        self.check()
        if self._detector is not None:
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread.ident is not None:
            self._thread.join(5)

    def wake(self) -> None:
        self._wake.set()

    @property
    def problem(self) -> str | None:
        """Why scoring is unavailable, or None."""
        if self._detector is None:
            return self._not_started
        since = self._busy_since
        if since is not None and time.monotonic() - since > self._timeout_s:
            return "the model takes too long"
        return self._error

    def check(self) -> None:
        """Write one log line and one audit row each time scoring becomes unavailable or works again."""
        with self._note_lock:
            problem = self.problem
            if (problem is not None) == self._noted:
                return
            if problem is not None:
                log.error("scoring is unavailable: %s. Events are still saved.", problem)
                self._store.audit(format_utc(self._now()), "scoring_unavailable", {"reason": problem})
            else:
                log.warning("scoring works again")
                self._store.audit(format_utc(self._now()), "scoring_available", {})
            self._noted = problem is not None

    def _run(self) -> None:
        delay = self._first_retry_s
        while not self._stop.is_set():
            self._wake.clear()
            try:
                self._drain()
                self._error, delay = None, self._first_retry_s
                self._quiet_check()
                self._wake.wait(30)
            except Exception as e:
                # Names and messages may hold attacker-controlled text: log the type only.
                self._error = f"scoring failed ({type(e).__name__})"
                self._quiet_check()
                self._stop.wait(delay)
                delay = min(delay * 2, MAX_RETRY_S)

    def _quiet_check(self) -> None:
        try:
            self.check()
        except Exception as e:
            log.error("scoring state not written to the audit log: %s", type(e).__name__)

    def _drain(self) -> None:
        pipeline = self._ready()
        pipeline.expire(self._now())
        while not self._stop.is_set():
            waiting = self._store.unscored(CHUNK)
            if not waiting:
                return
            self._score(waiting)

    def _ready(self) -> Pipeline:
        """The pipeline, with its open windows restored after a start or a failure."""
        if self._pipeline is not None:
            return self._pipeline
        assert self._detector is not None
        pipeline, now = Pipeline(self._detector), self._now()
        since = format_utc(now - timedelta(seconds=pipeline.idle_s))
        events = self._store.recently_scored(since, MAX_REBUILD_EVENTS)
        if len(events) == MAX_REBUILD_EVENTS:
            log.warning("only the last %d events were used to restore the time windows", len(events))
        for i in range(0, len(events), CHUNK):
            part = events[i:i + CHUNK]
            alerts = pipeline.apply(part, self._judge(pipeline, part), now)
            # Known window alerts are ignored by the store. New ones appear only if the rule changed.
            self._store.add_scores([], [a for a in alerts if a["kind"] == "window"])
        self._pipeline = pipeline
        return pipeline

    def _judge(self, pipeline: Pipeline, events: Sequence[dict[str, Any]]) -> list[Any]:
        self._busy_since = time.monotonic()
        try:
            return pipeline.judge(events)
        finally:
            self._busy_since = None

    def _score(self, events: list[dict[str, Any]]) -> None:
        pipeline = self._ready()
        started = time.perf_counter()
        try:
            verdicts = self._judge(pipeline, events)
            seconds = time.perf_counter() - started
            now = self._now()
            try:
                alerts = pipeline.apply(events, verdicts, now)
            except Exception:
                self._pipeline = None  # some events may already be counted
                raise
        except Exception as e:
            assert self._detector is not None
            self._detector.judge([PROBE])  # raises if the model itself is broken: retry everything later
            if len(events) > 1:  # find the event that breaks it, so it cannot block the others
                middle = len(events) // 2
                self._score(events[:middle])
                self._score(events[middle:])
                return
            log.error("one event from %s cannot be scored: %s", events[0]["agent_id"], type(e).__name__)
            self._store.mark_unscorable(events[0], format_utc(self._now()), type(e).__name__)
            return
        try:
            self._store.add_scores([(e["agent_id"], e["event_id"]) for e in events], alerts,
                                   (format_utc(now), seconds))
        except Exception:
            self._pipeline = None  # its windows already count events that were not saved as scored
            raise
        self._note_evictions(pipeline, now)

    def _note_evictions(self, pipeline: Pipeline, now: datetime) -> None:
        for agent_id, total in pipeline.evicted_windows.items():
            if total >= 2 * self._evictions_noted.get(agent_id, 0.5):  # 1, 2, 4, ...: a flood cannot fill the log
                self._evictions_noted[agent_id] = total
                log.warning("window detection for %s is incomplete: %d windows dropped", agent_id, total)
                self._store.audit(format_utc(now), "windows_dropped", {"agent_id": agent_id, "total": total})
