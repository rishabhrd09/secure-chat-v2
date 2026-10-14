"""Audit trail: a database row for every security decision, mirrored to the log.

The row is the record of truth. The JSON log line lets a SIEM alert on patterns,
such as repeated invite failures, without querying the database.
"""

from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from .logs import REQUEST_ID
from .models import AuditEvent

AUDIT_LOGGER = logging.getLogger("secure_chat_foundation.audit")


def record_audit(
    session: Session,
    *,
    event_type: str,
    outcome: str,
    actor_device_id: str | None = None,
    resource_id: str | None = None,
) -> None:
    """Add an audit row to the session; the caller commits it with the change it records."""
    session.add(
        AuditEvent(
            actor_device_id=actor_device_id,
            event_type=event_type,
            outcome=outcome,
            resource_id=resource_id,
        )
    )
    AUDIT_LOGGER.info(
        "audit",
        extra={
            "request_id": REQUEST_ID.get(),
            "event": event_type,
            "outcome": outcome,
            "device_id": actor_device_id,
            "resource_id": resource_id,
        },
    )
