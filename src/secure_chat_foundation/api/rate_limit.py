"""A compact in-process fixed-window limiter.

It is correct for one relay process, which is how this project is deployed.
Several workers or instances would each count separately; they would need a
shared limiter (for example Redis or an API gateway).
"""

from __future__ import annotations

import math
import threading
import time
from dataclasses import dataclass


class RateLimited(Exception):
    """Too many requests for one key in the current window."""

    def __init__(self, retry_after: int) -> None:
        super().__init__(f"rate limit exceeded; retry after {retry_after} s")
        self.retry_after = retry_after


@dataclass
class _Window:
    started_at: float
    count: int


class FixedWindowLimiter:
    def __init__(self, *, requests: int, window_seconds: int) -> None:
        self.requests = requests
        self.window_seconds = window_seconds
        self._windows: dict[str, _Window] = {}
        self._lock = threading.Lock()
        self._last_sweep = time.monotonic()

    def check(self, key: str, *, count: bool = True) -> None:
        """Raise RateLimited if ``key`` has no requests left; otherwise use one up.

        With ``count=False`` nothing is used up: that asks whether earlier ones were too many.
        """
        now = time.monotonic()
        with self._lock:
            self._sweep_locked(now)
            window = self._windows.get(key)
            if window is None or now - window.started_at >= self.window_seconds:
                if count:
                    self._windows[key] = _Window(started_at=now, count=1)
                return
            if window.count >= self.requests:
                # Round up: a client that waits exactly this long must find the window over.
                raise RateLimited(
                    max(1, math.ceil(self.window_seconds - (now - window.started_at)))
                )
            if count:
                window.count += 1

    def __len__(self) -> int:
        return len(self._windows)

    def _sweep_locked(self, now: float) -> None:
        """Forget finished windows once per window, so one key per client IP cannot pile up."""
        if now - self._last_sweep < self.window_seconds:
            return
        self._last_sweep = now
        stale = [
            key
            for key, window in self._windows.items()
            if now - window.started_at >= self.window_seconds
        ]
        for key in stale:
            del self._windows[key]
