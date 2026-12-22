"""Structured logging: one JSON object per line, ready to ship to a SIEM.

What is never logged: request or response bodies, headers, bearer tokens,
invite tokens, tickets and ciphertext. Access lines carry the route template
(not the raw path), the status, the duration, the client IP and a request ID.
The request ID is echoed to the client, so a user's report can be matched to
the relay's records.
"""

from __future__ import annotations

import json
import logging
import re
import uuid
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

REQUEST_ID: ContextVar[str | None] = ContextVar("request_id", default=None)
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

# Extra attributes copied from a LogRecord into the JSON line, in this order.
FIELDS = (
    "request_id",
    "event",
    "method",
    "route",
    "status",
    "duration_ms",
    "client_ip",
    "device_id",
    "outcome",
    "resource_id",
    "revoked_undelivered",
    "expired_undelivered",
    "deleted_tombstones",
)


def request_id_from(header_value: str | None) -> str:
    """Keep a well-formed upstream request ID (for example Caddy's); otherwise make one."""
    if header_value and _REQUEST_ID_RE.fullmatch(header_value):
        return header_value
    return uuid.uuid4().hex


class _RequestIdFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if getattr(record, "request_id", None) is None:
            record.request_id = REQUEST_ID.get()
        return True


class _SocketUrlFilter(logging.Filter):
    """Drop uvicorn's line per WebSocket: it quotes the URL, with any ticket put there.

    The relay logs every socket itself, without the URL.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        return '"WebSocket %s"' not in str(record.msg)


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname.lower(),
            "logger": record.name,
            "msg": record.getMessage(),
        }
        for key in FIELDS:
            value = record.__dict__.get(key)
            if value is not None:
                payload[key] = value
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, separators=(",", ":"), default=str)


class TextFormatter(logging.Formatter):
    """Human-readable lines for development, with the same extra fields as key=value."""

    def __init__(self) -> None:
        super().__init__("%(asctime)s %(levelname)s %(name)s %(message)s")

    def format(self, record: logging.LogRecord) -> str:
        line = super().format(record)
        extras = " ".join(
            f"{key}={record.__dict__[key]}"
            for key in FIELDS
            if record.__dict__.get(key) is not None
        )
        return f"{line} {extras}" if extras else line


def logging_config(*, log_format: str, level: str) -> dict[str, Any]:
    """A dictConfig for the relay and uvicorn; uvicorn's own access log is replaced."""
    formatter = "json" if log_format == "json" else "text"
    return {
        "version": 1,
        "disable_existing_loggers": False,
        "filters": {
            "request_id": {"()": _RequestIdFilter},
            "socket_url": {"()": _SocketUrlFilter},
        },
        "formatters": {
            "json": {"()": JsonFormatter},
            "text": {"()": TextFormatter},
        },
        "handlers": {
            "stdout": {
                "class": "logging.StreamHandler",
                "formatter": formatter,
                "filters": ["request_id", "socket_url"],
                "stream": "ext://sys.stdout",
            }
        },
        "loggers": {
            "secure_chat_foundation": {"handlers": ["stdout"], "level": level, "propagate": False},
            "uvicorn": {"handlers": ["stdout"], "level": level, "propagate": False},
            "uvicorn.access": {"handlers": [], "level": "WARNING", "propagate": False},
        },
        "root": {"handlers": ["stdout"], "level": "WARNING"},
    }
