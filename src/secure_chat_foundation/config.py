"""Application configuration loaded from environment variables.

Secrets can also be passed as files, the way Docker and Compose mount them:
for ``SECURE_CHAT_INVITE_TOKEN`` the relay accepts ``SECURE_CHAT_INVITE_TOKEN_FILE``,
and ``SECURE_CHAT_DATABASE_PASSWORD_FILE`` supplies the database password. Files
keep secrets out of ``docker inspect`` output and process environments.
"""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, cast
from urllib.parse import urlsplit

from sqlalchemy.engine import make_url

Environment = Literal["development", "production"]
LogFormat = Literal["json", "text"]

# The invite token is a shared secret; 32 characters of base64/hex is >= 128 bits.
MIN_INVITE_TOKEN_LENGTH = 32
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_TRUE = frozenset({"1", "true", "yes", "on"})
_FALSE = frozenset({"0", "false", "no", "off"})


class InsecureConfiguration(ValueError):
    """Settings that would weaken the relay's security in production."""


@dataclass(frozen=True)
class Settings:
    environment: Environment = "development"
    host: str = "127.0.0.1"
    port: int = 8000
    # repr=False: the URL can carry a database password.
    database_url: str = field(default="sqlite:///./secure_chat.db", repr=False)
    # None follows the environment: migrate on startup in development, only check in production.
    auto_migrate: bool | None = None
    allowed_origins: tuple[str, ...] = ("http://localhost:8000",)
    # When set, registration is invite-only and needs this shared secret.
    invite_token: str | None = field(default=None, repr=False)
    # Proxies whose X-Forwarded-For/-Proto headers are trusted (IPs or CIDRs, comma-separated).
    forwarded_allow_ips: str | None = None
    # None follows the environment: OpenAPI docs on in development, off in production.
    enable_docs: bool | None = None
    log_format: LogFormat = "text"
    log_level: str = "INFO"
    websocket_ticket_ttl_seconds: int = 60
    # A new socket must send its auth frame within this many seconds.
    websocket_auth_timeout_seconds: float = 5.0
    max_ciphertext_bytes: int = 128 * 1024
    # Whole request bodies; base64 and JSON add about a third to the ciphertext size.
    max_request_bytes: int = 256 * 1024
    inbox_page_size: int = 100
    rate_limit_requests: int = 120
    rate_limit_window_seconds: int = 60
    # Registration is the only unauthenticated write, so it gets a tighter per-IP limit.
    registration_rate_limit: int = 10
    # Undelivered ciphertext is purged after this many days.
    undelivered_ttl_days: int = 30
    # Content-free tombstones keep retries idempotent; they are deleted after this.
    tombstone_ttl_days: int = 90
    # How often the relay runs the retention purge itself; 0 disables it.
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
            "rate_limit_requests": self.rate_limit_requests,
            "rate_limit_window_seconds": self.rate_limit_window_seconds,
            "registration_rate_limit": self.registration_rate_limit,
            "undelivered_ttl_days": self.undelivered_ttl_days,
            "tombstone_ttl_days": self.tombstone_ttl_days,
        }
        for name, value in positive.items():
            if value <= 0:
                raise ValueError(f"{name} must be positive")
        if self.purge_interval_seconds < 0:
            raise ValueError("purge_interval_seconds must be 0 (off) or positive")

    @property
    def migrate_on_startup(self) -> bool:
        if self.auto_migrate is not None:
            return self.auto_migrate
        return self.environment != "production"

    @property
    def docs_enabled(self) -> bool:
        if self.enable_docs is not None:
            return self.enable_docs
        return self.environment != "production"

    @property
    def safe_database_url(self) -> str:
        """The database URL with any password masked, for logs and error messages."""
        return make_url(self.database_url).render_as_string(hide_password=True)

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
            elif hostname in _LOOPBACK_HOSTS or hostname.endswith(".localhost"):
                problems.append(f"origin {origin!r} is a loopback address")
        if not self.invite_token:
            problems.append(
                "SECURE_CHAT_INVITE_TOKEN is not set; production relays are invite-only"
            )
        elif len(self.invite_token) < MIN_INVITE_TOKEN_LENGTH:
            problems.append(
                f"SECURE_CHAT_INVITE_TOKEN is shorter than {MIN_INVITE_TOKEN_LENGTH} characters"
            )
        problems.extend(_proxy_problems(self.forwarded_allow_ips))
        return problems

    def require_safe_for_environment(self) -> None:
        if self.environment != "production":
            return
        problems = self.production_problems()
        if problems:
            raise InsecureConfiguration(
                "refusing to start in production: " + "; ".join(problems)
            )

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> Settings:
        env = os.environ if environ is None else environ

        def get(name: str, default: str) -> str:
            return env.get(f"SECURE_CHAT_{name}", default)

        database_url = get("DATABASE_URL", "sqlite:///./secure_chat.db")
        password = _read_secret(env, "SECURE_CHAT_DATABASE_PASSWORD", file_only=True)
        if password is not None:
            database_url = (
                make_url(database_url).set(password=password).render_as_string(hide_password=False)
            )
        origins = tuple(
            origin.strip()
            for origin in get("ALLOWED_ORIGINS", "http://localhost:8000").split(",")
            if origin.strip()
        )
        return cls(
            environment=cast(Environment, get("ENV", "development").strip().lower()),
            host=get("HOST", "127.0.0.1"),
            port=int(get("PORT", "8000")),
            database_url=database_url,
            auto_migrate=_optional_bool(env.get("SECURE_CHAT_AUTO_MIGRATE")),
            allowed_origins=origins,
            invite_token=_read_secret(env, "SECURE_CHAT_INVITE_TOKEN"),
            forwarded_allow_ips=env.get("SECURE_CHAT_FORWARDED_ALLOW_IPS") or None,
            enable_docs=_optional_bool(env.get("SECURE_CHAT_ENABLE_DOCS")),
            log_format=cast(LogFormat, get("LOG_FORMAT", "text").strip().lower()),
            log_level=get("LOG_LEVEL", "INFO").strip().upper(),
            websocket_ticket_ttl_seconds=int(get("WS_TICKET_TTL", "60")),
            websocket_auth_timeout_seconds=float(get("WS_AUTH_TIMEOUT", "5")),
            max_ciphertext_bytes=int(get("MAX_CIPHERTEXT_BYTES", str(128 * 1024))),
            max_request_bytes=int(get("MAX_REQUEST_BYTES", str(256 * 1024))),
            inbox_page_size=int(get("INBOX_PAGE_SIZE", "100")),
            rate_limit_requests=int(get("RATE_LIMIT_REQUESTS", "120")),
            rate_limit_window_seconds=int(get("RATE_LIMIT_WINDOW_SECONDS", "60")),
            registration_rate_limit=int(get("REGISTRATION_RATE_LIMIT", "10")),
            undelivered_ttl_days=int(get("UNDELIVERED_TTL_DAYS", "30")),
            tombstone_ttl_days=int(get("TOMBSTONE_TTL_DAYS", "90")),
            purge_interval_seconds=int(get("PURGE_INTERVAL_SECONDS", "3600")),
        )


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


def _optional_bool(value: str | None) -> bool | None:
    if value is None or not value.strip():
        return None
    lowered = value.strip().lower()
    if lowered in _TRUE:
        return True
    if lowered in _FALSE:
        return False
    raise ValueError(f"expected a boolean, got {value!r}")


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
