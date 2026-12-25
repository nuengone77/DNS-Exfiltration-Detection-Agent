"""M2: fixed detection rule over time windows (docs/M2_design.md). Stdlib only.

Offline evaluation and the server must both use WindowTracker, so they cannot disagree.

For each (agent_id, registered_domain, window):
    V = sum of len(sub) over DISTINCT subs           (data volume)
    F = number of distinct subs with M1 score >= t_med
Rule level: V >= v_min -> MEDIUM; V >= v_min and F >= f_min -> HIGH.
Reported severity: INFO if the domain is allowlisted; HIGH is reported as MEDIUM while
`high_enabled` is False (decision of 2026-12-22: until the lab evaluation is done).

Properties the tests check:
- V and F count distinct names, so a re-sent event changes nothing and the order of
  events does not change V, F or the level. No event_id bookkeeping is needed.
- Windows are tumbling, aligned to the epoch, and use event time.
- The per-window cap never changes the level: every sub has at least 1 character, so the
  cap (>= v_min and >= f_min) can only be reached after the limits are.
- Event timestamps never cause state to be dropped. Expiry uses the caller's clock, so an
  agent with a wrong or forged clock cannot blind detection with one far-future event.

Known limit: one machine that queries very many names can push its own least recently
used windows out of memory (never another agent's). `evicted_windows` counts this; a
non-zero value means that agent's results are incomplete.

Process names are carried for display only and never affect the rule (contract section 0).
"""

from __future__ import annotations

import math
from collections import OrderedDict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from common.domain import split_qname

MEDIUM, HIGH, INFO = "MEDIUM", "HIGH", "INFO"
MAX_EXAMPLES = 5


@dataclass(frozen=True)
class WindowConfig:
    """v_min and f_min are starting proposals, NOT calibrated or frozen values."""

    t_med: float  # from the frozen M1 model's manifest; no default on purpose
    windows_s: tuple[int, ...] = (600, 3600)
    v_min: int = 800
    f_min: int = 10
    high_enabled: bool = False
    # None = no cap (offline measurement, where the exact V and F are wanted).
    max_names_per_window: int | None = 5_000
    max_names_per_agent: int | None = 200_000

    def __post_init__(self) -> None:
        if not 0.0 < self.t_med <= 1.0:
            raise ValueError("t_med must be in (0, 1]")
        if not self.windows_s or len(set(self.windows_s)) != len(self.windows_s):
            raise ValueError("windows_s must be non-empty and without duplicates")
        if any(not isinstance(w, int) or w < 1 for w in self.windows_s):
            raise ValueError("window sizes must be whole seconds >= 1")
        if self.v_min < 1 or self.f_min < 1:
            raise ValueError("v_min and f_min must be >= 1")
        per_window = self.max_names_per_window
        if per_window is not None and per_window < max(self.v_min, self.f_min):
            raise ValueError("max_names_per_window below v_min or f_min could hide an alert")
        if self.max_names_per_agent is not None:
            # A window holds up to two sets (all subs, flagged subs).
            if per_window is None or self.max_names_per_agent < 2 * per_window:
                raise ValueError("max_names_per_agent must be >= 2 * max_names_per_window")


@dataclass(frozen=True)
class WindowStats:
    agent_id: str
    registered_domain: str
    window_s: int
    window_start: int  # epoch seconds, inclusive
    volume: int  # V; a lower bound when truncated
    flagged: int  # F; a lower bound when truncated
    level: str | None  # rule level before allowlist and high_enabled
    allowlisted: bool
    truncated: bool


@dataclass(frozen=True)
class WindowAlert:
    severity: str  # HIGH | MEDIUM | INFO
    event_ts: float  # event time of the query that crossed the limit
    stats: WindowStats
    example_qnames: tuple[str, ...]
    processes: tuple[str, ...]  # display only


@dataclass
class _Window:
    subs: set[str] = field(default_factory=set)
    flagged: set[str] = field(default_factory=set)
    volume: int = 0
    truncated: bool = False
    emitted: set[str] = field(default_factory=set)
    processes: dict[str, None] = field(default_factory=dict)
    examples: dict[str, None] = field(default_factory=dict)
    flagged_examples: dict[str, None] = field(default_factory=dict)
    touched: float = 0.0

    @property
    def names(self) -> int:
        return len(self.subs) + len(self.flagged)


_Key = tuple[str, int, int]  # registered_domain, window_s, window_start


class WindowTracker:
    def __init__(self, config: WindowConfig, allowlist: Iterable[str] = ()) -> None:
        self.config = config
        self.allowlist = frozenset(allowlist)  # exact registered domains, lowercase
        self.evicted_windows: dict[str, int] = {}
        self._agents: dict[str, OrderedDict[_Key, _Window]] = {}
        self._names: dict[str, int] = {}

    def add(self, agent_id: str, qname: str, ts: float, score: float,
            process: str | None = None, now: float | None = None, shown: str | None = None) -> list[WindowAlert]:
        """Add one query; return the alerts it causes (at most one per window size).

        ts: event time in epoch seconds. score: M1 score of this qname.
        now: receive time on the caller's clock, used only by expire(). Defaults to ts,
        which is right for offline replay; the server must pass its own clock.
        shown: the name to use in example_qnames, if not qname.
        """
        if not math.isfinite(ts):
            raise ValueError("ts must be finite")
        if not 0.0 <= score <= 1.0:  # also refuses NaN
            raise ValueError("score must be in [0, 1]")
        name = split_qname(qname)
        if not name.sub:
            return []
        cfg = self.config
        flagged = score >= cfg.t_med
        windows = self._agents.setdefault(agent_id, OrderedDict())
        alerts = []
        for size in cfg.windows_s:
            key = (name.registered_domain, size, math.floor(ts / size) * size)
            win = windows.get(key)
            if win is None:
                win = windows[key] = _Window()
            windows.move_to_end(key)
            win.touched = ts if now is None else now
            before = win.names
            self._count(win, name.sub, flagged)
            self._names[agent_id] = self._names.get(agent_id, 0) + win.names - before
            _remember(win.flagged_examples if flagged else win.examples, name.qname if shown is None else shown)
            if process:
                _remember(win.processes, process)
            alert = self._check(agent_id, key, win, ts)
            if alert:
                alerts.append(alert)
            self._enforce_agent_cap(agent_id, key)
        return alerts

    def expire(self, now: float, idle_s: float) -> int:
        """Forget windows not touched for idle_s on the caller's clock; return how many.

        An event that arrives for a forgotten window starts it again from zero.
        """
        if idle_s < max(self.config.windows_s):
            raise ValueError("idle_s must be at least the largest window")
        dropped = 0
        for agent_id, windows in list(self._agents.items()):
            for key in [k for k, w in windows.items() if now - w.touched > idle_s]:
                self._names[agent_id] -= windows.pop(key).names
                dropped += 1
            if not windows:
                del self._agents[agent_id], self._names[agent_id]
        return dropped

    def stats(self) -> Iterator[WindowStats]:
        """Current state of every window in memory, including those below the limits."""
        for agent_id, windows in self._agents.items():
            for key, win in windows.items():
                yield self._stats(agent_id, key, win)

    def _count(self, win: _Window, sub: str, flagged: bool) -> None:
        cap = self.config.max_names_per_window
        if sub not in win.subs:
            if cap is None or len(win.subs) < cap:
                win.subs.add(sub)
                win.volume += len(sub)
            else:
                win.truncated = True
        # Separate set: a flood of harmless names must not stop F from growing.
        if flagged and sub not in win.flagged:
            if cap is None or len(win.flagged) < cap:
                win.flagged.add(sub)
            else:
                win.truncated = True

    def _level(self, win: _Window) -> str | None:
        if win.volume < self.config.v_min:
            return None
        return HIGH if len(win.flagged) >= self.config.f_min else MEDIUM

    def _stats(self, agent_id: str, key: _Key, win: _Window) -> WindowStats:
        domain, size, start = key
        return WindowStats(agent_id, domain, size, start, win.volume, len(win.flagged),
                           self._level(win), domain in self.allowlist, win.truncated)

    def _check(self, agent_id: str, key: _Key, win: _Window, ts: float) -> WindowAlert | None:
        level = self._level(win)
        if level is None:
            return None
        if key[0] in self.allowlist:
            severity = INFO
        elif level == HIGH and not self.config.high_enabled:
            severity = MEDIUM
        else:
            severity = level
        if severity in win.emitted:
            return None
        win.emitted.add(severity)
        examples = [*win.flagged_examples, *win.examples][:MAX_EXAMPLES]
        return WindowAlert(severity, ts, self._stats(agent_id, key, win),
                           tuple(examples), tuple(win.processes))

    def _enforce_agent_cap(self, agent_id: str, current: _Key) -> None:
        cap = self.config.max_names_per_agent
        if cap is None:
            return
        windows = self._agents[agent_id]
        while self._names[agent_id] > cap:
            oldest = next(iter(windows))
            if oldest == current:  # cannot happen: one window holds at most cap names
                return
            self._names[agent_id] -= windows.pop(oldest).names
            self.evicted_windows[agent_id] = self.evicted_windows.get(agent_id, 0) + 1


def _remember(seen: dict[str, None], value: str) -> None:
    if len(seen) < MAX_EXAMPLES:
        seen.setdefault(value)
