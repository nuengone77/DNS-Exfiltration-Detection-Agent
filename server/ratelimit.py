"""Token bucket, one per key: a registered agent (A5) or a client address at login. Not thread-safe: use it from the event loop."""

from __future__ import annotations

import math
import time
from collections.abc import Callable


class RateLimiter:
    def __init__(self, per_second: float, burst: int, clock: Callable[[], float] = time.monotonic) -> None:
        self._rate, self._burst, self._clock = per_second, burst, clock
        self._buckets: dict[str, tuple[float, float]] = {}  # key -> (tokens left, time)

    def retry_after(self, key: str) -> int:
        """0 = allowed (and counted). Otherwise whole seconds to wait; refused calls are not counted."""
        now = self._clock()
        if len(self._buckets) > 1000:  # addresses are not a fixed list; a full bucket holds no information
            self._buckets = {k: (left, then) for k, (left, then) in self._buckets.items()
                             if left + (now - then) * self._rate < self._burst}
        left, then = self._buckets.get(key, (float(self._burst), now))
        left = min(self._burst, left + (now - then) * self._rate)
        if left >= 1:
            self._buckets[key] = left - 1, now
            return 0
        self._buckets[key] = left, now
        return max(1, math.ceil((1 - left) / self._rate))
