"""Tell the server regularly that the agent works (AG-5; contract section 4, CR-005).

Without heartbeats the server shows the agent as silent. So none is sent while the agent cannot read the Windows
log: an agent that runs but sees nothing must not look healthy.
It does NOT notice that Sysmon itself was stopped: then the log can still be read, but nothing new arrives in it.

Counts are totals since the spool folder was made, except events_retried and cpu_pct (since the start of the agent
and since the last heartbeat). events_dropped = events the contract cannot express or the server refused.
gap_events = events lost because the log was overwritten, or changed on disk before they were sent.
"""

from __future__ import annotations

import http.client
import json
import logging
import threading
import time
from collections.abc import Callable
from typing import Any

from agent import __version__
from agent.collector import Collector
from agent.config import AgentConfig
from agent.link import HINTS, WRONG_CLOCK, Link, utc_now
from agent.sender import Sender
from agent.usage import CpuMeter, rss_mb

log = logging.getLogger("agent")
_NOT_COLLECTING_S = 60  # longer than any single hiccup; the server waits 120 s before it says "silent"


class Heartbeat:
    def __init__(self, config: AgentConfig, link: Link, collector: Collector, sender: Sender, now: Callable[[], str] = utc_now) -> None:
        self.config, self.link, self.collector, self.sender, self._now = config, link, collector, sender, now
        self._started = time.monotonic()
        self._cpu = CpuMeter(lambda: collector.reader.cpu_s)
        self._problem = ""

    def message(self) -> dict[str, Any]:
        spool = self.collector.spool
        state = spool.state
        return {"schema_version": "2.0", "agent_id": self.config.agent_id, "agent_version": __version__, "ts_utc": self._now(),
                "uptime_s": round(time.monotonic() - self._started, 1), "forward_mode": "all", "spool_bytes": spool.bytes_used(),
                "events_collected": state.seq, "events_sent": max(0, state.sent_seq - state.damaged - state.rejected),
                "events_retried": self.sender.retried, "events_dropped": state.unusable + state.rejected,
                "prefilter_dropped": {"PF1": 0, "PF2": 0, "PF3": 0}, "cpu_pct": round(self._cpu.percent(), 2), "rss_mb": round(rss_mb(), 1),
                "chain_head": state.chain_head, "gap_events": state.gap_events + state.damaged, "config_sha256": self.config.config_sha256}

    def beat(self) -> bool:
        """Sends one. A missed one is not sent later: the next has newer numbers."""
        problem = self._try()
        if problem and problem != self._problem:  # once, not every time
            log.error("no heartbeat: %s", problem)
        elif self._problem and not problem:
            log.info("heartbeats work again")
        self._problem = problem
        return not problem

    def _try(self) -> str:
        if time.monotonic() - self.collector.worked_at > _NOT_COLLECTING_S:
            return "the agent does not collect, so the server should show it as silent"
        body = json.dumps(self.message()).encode("ascii")
        try:
            answer = self.link.post("/v1/heartbeat", body)
        except (OSError, http.client.HTTPException) as e:
            return f"cannot reach the server: {type(e).__name__}"
        if answer.code == "stale_timestamp":
            return WRONG_CLOCK
        if answer.status != 200:
            return f"the server refused it ({answer.status} {answer.code}): {HINTS.get(answer.status, 'see the log of the server')}"
        if answer.reply.get("status") == "duplicate":
            return "the clock of this machine went back. The server ignores heartbeats until it has passed the last one"
        return "" if answer.reply.get("status") == "accepted" else "the answer is not from the detection server"

    def run(self, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                self.beat()
            except Exception as e:  # must not end the thread
                log.error("no heartbeat: internal problem: %s", type(e).__name__)
            stop.wait(self.config.heartbeat_interval_s)
