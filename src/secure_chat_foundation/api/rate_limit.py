"""A compact in-process fixed-window limiter suitable for the portfolio demo.

Production deployments should use a distributed limiter (for example Redis or
an API gateway) so limits are consistent across workers and instances.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass

from fastapi import HTTPException, status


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

    def check(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            window = self._windows.get(key)
            if window is None or now - window.started_at >= self.window_seconds:
                self._windows[key] = _Window(started_at=now, count=1)
                return
            if window.count >= self.requests:
                retry_after = max(1, int(self.window_seconds - (now - window.started_at)))
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="rate limit exceeded",
                    headers={"Retry-After": str(retry_after)},
                )
            window.count += 1
