"""Retention jobs for the ciphertext relay.

Delivered and rejected messages are purged at acknowledgement time.  This module
covers what acknowledgement cannot: messages that are never fetched, and the
small metadata tombstones kept for idempotency.  The relay runs it every
``SECURE_CHAT_PURGE_INTERVAL_SECONDS``; ``secure-chat-admin purge`` runs it by hand.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .models import EncryptedMessage, utc_now


@dataclass(frozen=True)
class PurgeResult:
    expired_undelivered: int
    deleted_tombstones: int


def purge_content(row: EncryptedMessage, *, disposition: str, now: datetime) -> None:
    """Drop the stored ciphertext and session-init, keeping routing metadata."""
    row.nonce_b64 = None
    row.ciphertext_b64 = None
    row.session_init_json = None
    row.disposition = disposition
    row.purged_at = now


def purge_expired(
    session: Session,
    *,
    undelivered_ttl_days: int,
    tombstone_ttl_days: int,
    now: datetime | None = None,
) -> PurgeResult:
    """Expire undelivered ciphertext, then delete tombstones past their TTL."""
    current = now or utc_now()
    stale = session.scalars(
        select(EncryptedMessage).where(
            EncryptedMessage.acknowledged_at.is_(None),
            EncryptedMessage.purged_at.is_(None),
            EncryptedMessage.created_at < current - timedelta(days=undelivered_ttl_days),
        )
    ).all()
    for row in stale:
        purge_content(row, disposition="expired", now=current)
    deleted = session.execute(
        delete(EncryptedMessage).where(
            EncryptedMessage.purged_at.is_not(None),
            EncryptedMessage.purged_at < current - timedelta(days=tombstone_ttl_days),
        )
    )
    session.commit()
    return PurgeResult(
        expired_undelivered=len(stale),
        deleted_tombstones=int(getattr(deleted, "rowcount", 0) or 0),
    )
