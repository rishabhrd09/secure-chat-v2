"""What the relay deletes on its own, besides the content of acknowledged messages.

That is messages to and from revoked devices, messages nobody fetches, and the small
metadata rows that keep retries idempotent. The relay runs ``purge_expired`` every
``SECURE_CHAT_PURGE_INTERVAL_SECONDS``; ``secure-chat-admin purge`` runs it by hand.

All of it works in batches and never loads a message. The queue can be larger than the
relay's memory, and one statement over all of it could hit the database's time limit.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, cast

from sqlalchemy import (
    ColumnElement,
    CursorResult,
    Delete,
    Select,
    Update,
    delete,
    select,
    update,
)
from sqlalchemy.orm import Session

from .models import UNDELIVERED, Device, EncryptedMessage, utc_now

# Messages per transaction.
BATCH_SIZE = 500
CONTENT_COLUMNS = ("nonce_b64", "ciphertext_b64", "session_init_json")


@dataclass(frozen=True)
class PurgeResult:
    revoked_undelivered: int
    expired_undelivered: int
    deleted_tombstones: int


def without_content(*, disposition: str, now: datetime) -> dict[str, Any]:
    """New column values for a message that loses its content but keeps its metadata."""
    return {**dict.fromkeys(CONTENT_COLUMNS), "disposition": disposition, "purged_at": now}


def purge_queue(session: Session, *which: ColumnElement[bool], disposition: str) -> int:
    """Drop the content of undelivered messages; return how many there were."""
    values = without_content(disposition=disposition, now=utc_now())
    return _in_batches(session, update(EncryptedMessage).values(values), *UNDELIVERED, *which)


def purge_revoked(session: Session, devices: Iterable[str] | Select[str]) -> int:
    """Drop what is queued to and from these revoked devices; return how many messages.

    They can fetch nothing any more, and no client shows what they sent, because a thief may
    have sent it. If it stayed, one person could fill the relay all the same: queue as much
    as is allowed, revoke the device, register the next one, and start again.
    """
    received = EncryptedMessage.recipient_device_id.in_(devices)
    sent = EncryptedMessage.sender_device_id.in_(devices)
    return purge_queue(session, received, disposition="recipient_revoked") + purge_queue(
        session, sent, disposition="sender_revoked"
    )


def purge_expired(
    session: Session,
    *,
    undelivered_ttl_days: int,
    tombstone_ttl_days: int,
    now: datetime | None = None,
) -> PurgeResult:
    """Purge what is out of date. Safe to run at any time, and again after a crash."""
    current = now or utc_now()
    return PurgeResult(
        # Usually none: only what was sent while the device was being revoked.
        revoked_undelivered=purge_revoked(
            session, select(Device.id).where(Device.revoked.is_(True))
        ),
        expired_undelivered=purge_queue(
            session,
            EncryptedMessage.created_at < current - timedelta(days=undelivered_ttl_days),
            disposition="expired",
        ),
        deleted_tombstones=_in_batches(
            session,
            delete(EncryptedMessage),
            EncryptedMessage.purged_at < current - timedelta(days=tombstone_ttl_days),
        ),
    )


def _in_batches(session: Session, change: Update | Delete, *which: ColumnElement[bool]) -> int:
    """Apply a change that makes ``which`` untrue to every message it is true for."""
    total = 0
    while ids := session.scalars(select(EncryptedMessage.id).where(*which).limit(BATCH_SIZE)).all():
        # The condition again: a message may have been acknowledged since.
        batch = change.where(EncryptedMessage.id.in_(ids), *which)
        result = session.execute(batch, execution_options={"synchronize_session": False})
        session.commit()
        total += cast("CursorResult[Any]", result).rowcount
    return total
