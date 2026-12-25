"""Send the collected events to the server (AG-4; contract section 3, CR-004).

One batch at a time, in order. What is being sent is written to state.json first, so after a crash or a restart
the same batch goes out again under the same number and with the same bytes, and the server can tell that it
already has it. Only a batch that waited too long gets a new time and signature. Nothing is thrown away: whatever
the server answers, events it did not accept stay in the spool and are tried again, at the latest every _RETRY_MAX_S.
"""

from __future__ import annotations

import http.client
import json
import logging
import random
import threading
from collections import Counter
from collections.abc import Callable
from typing import Any

from agent import __version__
from agent.config import AgentConfig
from agent.link import HINTS, WRONG_CLOCK, Answer, Link, utc_now
from agent.spool import Spool

log = logging.getLogger("agent")
_GAP_S = 0.25            # between two batches while many wait: stays below the server's 5 requests per second
_RETRY_FIRST_S, _RETRY_MAX_S = 1.0, 60.0


class Sender:
    def __init__(self, config: AgentConfig, spool: Spool, link: Link, now: Callable[[], str] = utc_now) -> None:
        self.config, self.spool, self.link, self._now = config, spool, link, now
        self._events: list[bytes] = []  # of the batch in spool.state.batch
        self._failures, self._problem = 0, ""
        self.sent = self.retried = 0    # events accepted, and events sent again, since this start

    def step(self) -> float:
        """Sends at most one batch. Returns how many seconds to wait before the next step."""
        if not self._events and not self._prepare():
            return self.config.send_interval_s
        try:
            status, code, reply, wait = self._post()
            if status == 400 and code == "stale_timestamp":  # it waited too long: same events, new time (CR-004)
                self.spool.claim({**self._batch(), "ts_sent_utc": self._now()})
                status, code, reply, wait = self._post()
                if code == "stale_timestamp":
                    return self._failed(WRONG_CLOCK)
        except (OSError, http.client.HTTPException) as e:
            return self._failed(f"cannot reach the server: {type(e).__name__}")
        batch = self._batch()
        if status != 200:
            return self._failed(f"the server refused a batch ({status} {code}): {HINTS.get(status, 'see the log of the server')}", wait)
        if reply.get("status") not in ("accepted", "duplicate") or reply.get("batch_seq") != batch["batch_seq"]:
            return self._failed("the answer is not from the detection server")
        self._accepted(batch, reply)
        return _GAP_S if self.spool.state.sent_seq < self.spool.state.seq else self.config.send_interval_s

    def _batch(self) -> dict[str, Any]:
        batch = self.spool.state.batch
        assert batch is not None
        return batch

    def _prepare(self) -> bool:
        """Fills self._events, with the batch that was being sent before a restart or with a new one."""
        state = self.spool.state
        if state.batch:
            found = self.spool.waiting(len_max=None, bytes_max=None, up_to=state.batch["last"])
            if not found.events:
                log.error("batch %d can no longer be read from the spool", state.batch["batch_seq"])
                self.spool.acknowledge(state.batch["last"])
                return False
            self.retried += len(found.events)
        else:
            found = self.spool.waiting(self.config.max_batch_events, self.config.max_batch_bytes)
            if not found.events:
                return False
            if found.damaged:
                log.error("%d events were changed or removed before they were sent. They are not sent; the server sees a gap", found.damaged)
            self.spool.claim({"batch_seq": state.batch_seq + 1, "last": found.last, "ts_sent_utc": self._now(), "chain_head": found.chain_head,
                              "agent_version": __version__, "config_sha256": self.config.config_sha256}, found.damaged)
        self._events = found.events
        return True

    def _post(self) -> Answer:
        head = {"schema_version": "2.0", "agent_id": self.config.agent_id, **{k: v for k, v in self._batch().items() if k != "last"}}
        return self.link.post("/v1/events", json.dumps(head, separators=(",", ":")).encode("ascii")[:-1]
                              + b',"events":[' + b",".join(self._events) + b"]}")

    def _accepted(self, batch: dict[str, Any], reply: dict[str, Any]) -> None:
        rejected = reply.get("rejected")
        reasons = Counter(str(r.get("reason"))[:40] for r in rejected if isinstance(r, dict)) if isinstance(rejected, list) else Counter()
        if reasons and reply["status"] == "accepted":
            log.error("the server did not take %d events of batch %d: %s", sum(reasons.values()), batch["batch_seq"],
                      ascii(dict(reasons)))
        self.spool.acknowledge(batch["last"], sum(reasons.values()) if reply["status"] == "accepted" else 0)
        self.sent += len(self._events) - sum(reasons.values())
        self._events = []
        if self._failures:
            log.info("sending works again. %d events wait", self.spool.state.seq - self.spool.state.sent_seq)
        self._failures, self._problem = 0, ""

    def _failed(self, problem: str, wait: float | None = None) -> float:
        if problem != self._problem:  # once, not at every attempt
            log.error("not sent, trying again: %s", problem)
        self._problem = problem
        delay = min(_RETRY_MAX_S, _RETRY_FIRST_S * 2 ** min(self._failures, 10))
        self._failures += 1
        self.retried += len(self._events)
        # Random, so that agents do not all come back in the same moment after an outage.
        return max(delay * random.uniform(0.5, 1), min(wait or 0, _RETRY_MAX_S))

    def run(self, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                wait = self.step()
            except Exception as e:  # e.g. the disk is full. Collecting goes on, and so must sending
                wait = self._failed(f"internal problem: {type(e).__name__}")
            stop.wait(wait)
