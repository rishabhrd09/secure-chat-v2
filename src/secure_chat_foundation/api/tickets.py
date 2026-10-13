"""Single-use, short-lived WebSocket tickets."""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class Ticket:
    device_id: str
    expires_at: float


class TicketStore:
    def __init__(self, ttl_seconds: int = 60) -> None:
        self.ttl_seconds = ttl_seconds
        self._tickets: dict[str, Ticket] = {}
        self._lock = threading.Lock()

    def issue(self, device_id: str) -> str:
        value = secrets.token_urlsafe(32)
        with self._lock:
            self._discard_expired_locked()
            self._tickets[value] = Ticket(
                device_id=device_id,
                expires_at=time.monotonic() + self.ttl_seconds,
            )
        return value

    def consume(self, value: str) -> str | None:
        with self._lock:
            self._discard_expired_locked()
            ticket = self._tickets.pop(value, None)
        return None if ticket is None else ticket.device_id

    def _discard_expired_locked(self) -> None:
        now = time.monotonic()
        expired = [value for value, ticket in self._tickets.items() if ticket.expires_at <= now]
        for value in expired:
            self._tickets.pop(value, None)
