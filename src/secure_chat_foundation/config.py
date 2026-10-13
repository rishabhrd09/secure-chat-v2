"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    database_url: str = "sqlite:///./secure_chat.db"
    allowed_origins: tuple[str, ...] = ("http://localhost:8000",)
    websocket_ticket_ttl_seconds: int = 60
    # A new socket must send its auth frame within this many seconds.
    websocket_auth_timeout_seconds: float = 5.0
    max_ciphertext_bytes: int = 128 * 1024
    inbox_page_size: int = 100
    rate_limit_requests: int = 120
    rate_limit_window_seconds: int = 60
    # Undelivered ciphertext is purged after this many days (secure-chat-admin purge).
    undelivered_ttl_days: int = 30
    # Content-free tombstones keep retries idempotent; they are deleted after this.
    tombstone_ttl_days: int = 90

    @classmethod
    def from_env(cls) -> Settings:
        origins = tuple(
            origin.strip()
            for origin in os.getenv(
                "SECURE_CHAT_ALLOWED_ORIGINS", "http://localhost:8000"
            ).split(",")
            if origin.strip()
        )
        return cls(
            database_url=os.getenv(
                "SECURE_CHAT_DATABASE_URL", "sqlite:///./secure_chat.db"
            ),
            allowed_origins=origins,
            websocket_ticket_ttl_seconds=int(
                os.getenv("SECURE_CHAT_WS_TICKET_TTL", "60")
            ),
            websocket_auth_timeout_seconds=float(
                os.getenv("SECURE_CHAT_WS_AUTH_TIMEOUT", "5")
            ),
            max_ciphertext_bytes=int(
                os.getenv("SECURE_CHAT_MAX_CIPHERTEXT_BYTES", str(128 * 1024))
            ),
            inbox_page_size=int(os.getenv("SECURE_CHAT_INBOX_PAGE_SIZE", "100")),
            rate_limit_requests=int(os.getenv("SECURE_CHAT_RATE_LIMIT_REQUESTS", "120")),
            rate_limit_window_seconds=int(
                os.getenv("SECURE_CHAT_RATE_LIMIT_WINDOW_SECONDS", "60")
            ),
            undelivered_ttl_days=int(os.getenv("SECURE_CHAT_UNDELIVERED_TTL_DAYS", "30")),
            tombstone_ttl_days=int(os.getenv("SECURE_CHAT_TOMBSTONE_TTL_DAYS", "90")),
        )
