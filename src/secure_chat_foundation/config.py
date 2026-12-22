"""Application configuration loaded from environment variables.

Secrets can also be passed as files, the way Docker and Compose mount them:
for ``SECURE_CHAT_INVITE_TOKEN`` the relay accepts ``SECURE_CHAT_INVITE_TOKEN_FILE``,
and ``SECURE_CHAT_DATABASE_PASSWORD_FILE`` supplies the database password. Files
keep secrets out of ``docker inspect`` output and process environments.
"""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from sqlalchemy.engine import make_url

from secure_chat_foundation.wire import LOOPBACK_HOSTS

Environment = Literal["development", "production"]
LogFormat = Literal["json", "text"]

# The invite token is a shared secret; 32 characters of base64/hex is >= 128 bits.
MIN_INVITE_TOKEN_LENGTH = 32


class InsecureConfiguration(ValueError):
    """Settings that would weaken the relay's security in production."""


@dataclass(frozen=True)
class Settings:
    environment: Environment = "development"
    host: str = "127.0.0.1"
    port: int = 8000
    # repr=False: the URL can carry a database password.
    database_url: str = field(default="sqlite:///./secure_chat.db", repr=False)
    allowed_origins: tuple[str, ...] = ("http://localhost:8000", "http://127.0.0.1:8000")
    # When set, registration is invite-only and needs this shared secret.
    invite_token: str | None = field(default=None, repr=False)
    # Proxies whose X-Forwarded-For/-Proto headers are trusted (IPs or CIDRs, comma-separated).
    forwarded_allow_ips: str | None = None
    log_format: LogFormat = "text"
    log_level: str = "INFO"
    websocket_ticket_ttl_seconds: int = 60
    # A new socket must send its auth frame within this many seconds.
    websocket_auth_timeout_seconds: float = 5.0
    max_ciphertext_bytes: int = 128 * 1024
    # Whole request bodies; base64 and JSON add about a third to the ciphertext size.
    max_request_bytes: int = 256 * 1024
    inbox_page_size: int = 100
    # A page stops adding messages at about this many bytes of encoded content (but
    # always holds one). The proxy gives an answer 30 s, so 256 KiB needs 70 kbit/s: a
    # phone with one bar can empty a full inbox. It also makes slow readers cheap.
    inbox_page_bytes: int = 256 * 1024
    rate_limit_requests: int = 120
    rate_limit_window_seconds: int = 60
    # Registration is the only unauthenticated write, so it gets a tighter per-IP limit.
    registration_rate_limit: int = 10
    # Together these bound the queue: 200 x 50 messages of 175 KB are 1.75 GB.
    max_undelivered_per_sender: int = 200
    max_active_devices: int = 50
    # Undelivered ciphertext is purged after this many days.
    undelivered_ttl_days: int = 30
    # Content-free tombstones keep retries idempotent; they are deleted after this.
    tombstone_ttl_days: int = 90
    # How often the relay runs the retention purge itself; 0 (development only) never does.
    purge_interval_seconds: int = 3600

    def __post_init__(self) -> None:
        if self.environment not in ("development", "production"):
            raise ValueError(f"unknown environment {self.environment!r}")
        if self.log_format not in ("json", "text"):
            raise ValueError(f"unknown log format {self.log_format!r}")
        if not 0 < self.port < 65536:
            raise ValueError(f"port {self.port} is out of range")
        positive = {
            "websocket_ticket_ttl_seconds": self.websocket_ticket_ttl_seconds,
            "websocket_auth_timeout_seconds": self.websocket_auth_timeout_seconds,
            "max_ciphertext_bytes": self.max_ciphertext_bytes,
            "max_request_bytes": self.max_request_bytes,
            "inbox_page_size": self.inbox_page_size,
            "inbox_page_bytes": self.inbox_page_bytes,
            "rate_limit_requests": self.rate_limit_requests,
            "rate_limit_window_seconds": self.rate_limit_window_seconds,
            "registration_rate_limit": self.registration_rate_limit,
            "max_undelivered_per_sender": self.max_undelivered_per_sender,
            "max_active_devices": self.max_active_devices,
            "undelivered_ttl_days": self.undelivered_ttl_days,
            "tombstone_ttl_days": self.tombstone_ttl_days,
        }
        for name, value in positive.items():
            if value <= 0:
                raise ValueError(f"{name} must be positive")
        if self.purge_interval_seconds < 0:
            raise ValueError("purge_interval_seconds must be 0 (off) or positive")

    @property
    def is_production(self) -> bool:
        """Production serves no API docs, and never changes the database schema by itself."""
        return self.environment == "production"

    def production_problems(self) -> list[str]:
        """Everything about these settings that is unsafe for an internet-facing relay."""
        problems: list[str] = []
        if make_url(self.database_url).get_backend_name() == "sqlite":
            problems.append("SECURE_CHAT_DATABASE_URL uses SQLite; production needs PostgreSQL")
        if not self.allowed_origins:
            problems.append("SECURE_CHAT_ALLOWED_ORIGINS is empty, which disables the Origin check")
        for origin in self.allowed_origins:
            parts = urlsplit(origin)
            hostname = parts.hostname or ""
            if parts.scheme != "https":
                problems.append(f"origin {origin!r} is not https")
            elif hostname in LOOPBACK_HOSTS or hostname.endswith(".localhost"):
                problems.append(f"origin {origin!r} is a loopback address")
        if not self.invite_token:
            problems.append(
                "SECURE_CHAT_INVITE_TOKEN is not set; production relays are invite-only"
            )
        elif len(self.invite_token) < MIN_INVITE_TOKEN_LENGTH:
            problems.append(
                f"SECURE_CHAT_INVITE_TOKEN is shorter than {MIN_INVITE_TOKEN_LENGTH} characters"
            )
        if not self.purge_interval_seconds:
            problems.append(
                "SECURE_CHAT_PURGE_INTERVAL_SECONDS is 0, which keeps undelivered messages forever"
            )
        problems.extend(_proxy_problems(self.forwarded_allow_ips))
        return problems

    def require_safe_for_environment(self) -> None:
        if not self.is_production:
            return
        problems = self.production_problems()
        if problems:
            raise InsecureConfiguration("refusing to start in production: " + "; ".join(problems))

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> Settings:
        """Read ``SECURE_CHAT_*`` variables; an unset one keeps the default above."""
        env = os.environ if environ is None else environ
        values: dict[str, Any] = {
            field_name: parse(env[f"SECURE_CHAT_{name}"])
            for name, (field_name, parse) in ENV_VARIABLES.items()
            if f"SECURE_CHAT_{name}" in env
        }
        values["invite_token"] = _read_secret(env, "SECURE_CHAT_INVITE_TOKEN")
        password = _read_secret(env, "SECURE_CHAT_DATABASE_PASSWORD", file_only=True)
        if password is not None:
            url = make_url(values.get("database_url", cls.database_url)).set(password=password)
            values["database_url"] = url.render_as_string(hide_password=False)
        return cls(**values)


def _proxy_problems(forwarded_allow_ips: str | None) -> list[str]:
    """Behind a proxy, the trusted list decides whose X-Forwarded-For counts."""
    trusted = [item.strip() for item in (forwarded_allow_ips or "").split(",") if item.strip()]
    if not trusted:
        return [
            "SECURE_CHAT_FORWARDED_ALLOW_IPS is not set; behind the proxy every client "
            "would share the proxy's address, and its rate limits"
        ]
    problems: list[str] = []
    for item in trusted:
        if item == "*":
            problems.append("SECURE_CHAT_FORWARDED_ALLOW_IPS='*' lets any client spoof its IP")
            continue
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError:
            problems.append(f"SECURE_CHAT_FORWARDED_ALLOW_IPS entry {item!r} is not an address")
            continue
        if network.prefixlen == 0:
            problems.append(f"SECURE_CHAT_FORWARDED_ALLOW_IPS entry {item!r} trusts every address")
    return problems


def _origins(value: str) -> tuple[str, ...]:
    return tuple(origin.strip() for origin in value.split(",") if origin.strip())


# SECURE_CHAT_<name>: the setting it sets, and how to parse it. The two secrets are not
# here: _read_secret reads them, so they can also come from a file (<name>_FILE).
ENV_VARIABLES: dict[str, tuple[str, Callable[[str], object]]] = {
    "ENV": ("environment", lambda value: value.strip().lower()),
    "HOST": ("host", str),
    "PORT": ("port", int),
    "DATABASE_URL": ("database_url", str),
    "ALLOWED_ORIGINS": ("allowed_origins", _origins),
    "FORWARDED_ALLOW_IPS": ("forwarded_allow_ips", lambda value: value or None),
    "LOG_FORMAT": ("log_format", lambda value: value.strip().lower()),
    "LOG_LEVEL": ("log_level", lambda value: value.strip().upper()),
    "WS_TICKET_TTL": ("websocket_ticket_ttl_seconds", int),
    "WS_AUTH_TIMEOUT": ("websocket_auth_timeout_seconds", float),
    "MAX_CIPHERTEXT_BYTES": ("max_ciphertext_bytes", int),
    "MAX_REQUEST_BYTES": ("max_request_bytes", int),
    "INBOX_PAGE_SIZE": ("inbox_page_size", int),
    "INBOX_PAGE_BYTES": ("inbox_page_bytes", int),
    "RATE_LIMIT_REQUESTS": ("rate_limit_requests", int),
    "RATE_LIMIT_WINDOW_SECONDS": ("rate_limit_window_seconds", int),
    "REGISTRATION_RATE_LIMIT": ("registration_rate_limit", int),
    "MAX_UNDELIVERED_PER_SENDER": ("max_undelivered_per_sender", int),
    "MAX_ACTIVE_DEVICES": ("max_active_devices", int),
    "UNDELIVERED_TTL_DAYS": ("undelivered_ttl_days", int),
    "TOMBSTONE_TTL_DAYS": ("tombstone_ttl_days", int),
    "PURGE_INTERVAL_SECONDS": ("purge_interval_seconds", int),
}


def _read_secret(env: Mapping[str, str], name: str, *, file_only: bool = False) -> str | None:
    """Read NAME, or the file named by NAME_FILE; refuse both at once."""
    inline = None if file_only else (env.get(name) or None)
    path = env.get(f"{name}_FILE") or None
    if inline is not None and path is not None:
        raise ValueError(f"set {name} or {name}_FILE, not both")
    if path is None:
        return inline
    value = Path(path).read_text(encoding="utf-8").strip()
    if not value:
        raise ValueError(f"{name}_FILE points at an empty file")
    return value
