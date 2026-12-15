"""Sliding-window in-memory rate limiter."""

from __future__ import annotations

import threading
from collections import deque
from datetime import datetime, timedelta

from app.core.clock import Clock


class RateLimiter:
    """Thread-safe 60-second sliding-window rate limiter keyed by user or IP."""

    def __init__(self, limit_per_min: int, clock: Clock) -> None:
        self._limit = limit_per_min
        self._clock = clock
        self._lock = threading.Lock()
        self._hits: dict[str, deque[datetime]] = {}

    def hit(self, key: str) -> bool:
        """Record a request if under limit; return False without recording if limit is reached."""
        if self._limit <= 0:
            return False
        now = self._clock.now()
        cutoff = now - timedelta(seconds=60)
        with self._lock:
            q = self._hits.setdefault(key, deque())
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self._limit:
                return False
            q.append(now)
            return True

    def reset(self) -> None:
        """Clear all recorded timestamps."""
        with self._lock:
            self._hits.clear()
