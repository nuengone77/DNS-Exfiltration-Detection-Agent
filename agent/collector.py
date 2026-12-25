"""Move new Sysmon events from the Windows log to the spool."""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import replace

from agent.config import AgentConfig
from agent.reader import Reader, ReadError
from agent.spool import Spool, SpoolFull
from agent.sysmon import Record, Unusable, to_event

log = logging.getLogger("agent")
_CHUNK = 500


class Collector:
    def __init__(self, config: AgentConfig, reader: Reader, spool: Spool) -> None:
        self.config, self.reader, self.spool = config, reader, spool
        self.collected = 0  # since this start
        self.worked_at = time.monotonic()  # last time the log could be read and nothing kept events out of the spool

    def begin(self) -> None:
        """First start only: decide where to begin. A ReadError here stops the agent at once."""
        newest = self.reader.newest()
        state = self.spool.state
        if state.record_id is not None:
            log.info("continuing after event number %d", state.seq)
        elif self.config.start_from == "now" and newest:
            self.spool.save([], replace(state, record_id=newest.id, record_created=newest.created))
            log.info("first start: collecting from now on")
        else:
            self.spool.save([], replace(state, record_id=0))
            log.info("first start: collecting from the oldest event in the log")

    def _next(self, limit: int) -> list[Record]:
        """New records only.

        Reads from the last known record on, INCLUDING it. If it is not there, or is another event with the
        same number, the log was cleared or has overwritten it, and everything now in the log is new.
        """
        state = self.spool.state
        if not state.record_id:
            return self.reader.after(0, limit)
        for _ in range(2):  # twice: a wrong "it is gone" would collect the whole log again
            found = self.reader.after(state.record_id - 1, limit + 1)
            if found and (found[0].id, found[0].created) == (state.record_id, state.record_created):
                return found[1:]
        found = self.reader.after(0, limit)
        # Overwritten: the numbers in between are lost events, or entries of another kind. Cleared: the count starts
        # again and nothing tells how many there were, so 1 stands for "at least one may be missing".
        lost = found[0].id - state.record_id - 1 if found and found[0].id > state.record_id else 1
        log.warning("the Windows log was cleared or overwritten: events may be missing. Continuing with its oldest event")
        self.spool.save([], replace(state, record_id=0, record_created="", breaks=state.breaks + 1, gap_events=state.gap_events + lost))
        return found

    def poll(self) -> int:
        """One round. Returns how many events were written."""
        written = seen = 0
        while seen < self.config.max_events_per_poll:
            limit = min(_CHUNK, self.config.max_events_per_poll - seen)
            records = self._next(limit)
            if not records:
                break
            state, lines = self.spool.state, []
            for r in records:
                state = replace(state, record_id=r.id, record_created=r.created)
                try:
                    event = to_event(r.xml, self.config.agent_id, state.seq + 1)
                except Unusable as e:
                    state = replace(state, unusable=state.unusable + 1)
                    log.warning("log entry %d not collected: %s", r.id, e)
                    continue
                state = replace(state, seq=state.seq + 1)
                lines.append({"record_id": r.id, "record_created": r.created, "event": event})
            self.spool.save(lines, state)
            seen += len(records)
            written += len(lines)
            if len(records) < limit:
                break
        self.collected += written
        return written

    def run(self, stop: threading.Event) -> None:
        """Until `stop`. Errors are logged when they start and end, and tried again; nothing is skipped."""
        failing = False
        while not stop.is_set():
            try:
                self.poll()
                self.worked_at = time.monotonic()
                if failing:
                    log.info("working again")
                failing = False
            except SpoolFull:
                if not failing:
                    log.error("the spool is full of events that were not sent. Not reading on: new events wait in the Windows log")
                failing = True
            except (ReadError, OSError) as e:
                if not failing:
                    log.error("cannot collect, trying again: %s", e if isinstance(e, ReadError) else f"writing: {type(e).__name__} {e.errno}")
                failing = True
            stop.wait(self.config.poll_interval_s)
