"""Reading a device's inbox, one bounded page at a time."""

from __future__ import annotations

from sqlalchemy import Integer, func, select, type_coerce
from sqlalchemy.orm import Session

from .models import EncryptedMessage


def inbox_page(
    session: Session, device_id: str, *, cursor: int, limit: int, max_bytes: int
) -> tuple[list[EncryptedMessage], int]:
    """Queued messages after ``cursor``, oldest first, and the cursor for the next page.

    A page holds at most ``limit`` messages and stops before ``max_bytes`` of encoded
    content, but always holds one, so every message can be fetched. Sizes are read
    first: a large message that does not fit is never loaded.
    """
    queued = (
        EncryptedMessage.recipient_device_id == device_id,
        EncryptedMessage.acknowledged_at.is_(None),
        EncryptedMessage.purged_at.is_(None),
    )
    size = type_coerce(
        func.length(EncryptedMessage.ciphertext_b64)
        + func.coalesce(func.length(EncryptedMessage.session_init_json), 0),
        Integer,
    )
    candidates = session.execute(
        select(EncryptedMessage.id, size)
        .where(*queued, EncryptedMessage.id > cursor)
        .order_by(EncryptedMessage.id)
        .limit(limit)
    ).all()
    chosen: list[int] = []
    total = 0
    for message_id, message_size in candidates:
        total += message_size
        if chosen and total > max_bytes:
            break
        chosen.append(message_id)
    if not chosen:
        return [], cursor
    # The filters again: a message acknowledged meanwhile is skipped, not served empty.
    rows = session.scalars(
        select(EncryptedMessage)
        .where(*queued, EncryptedMessage.id.in_(chosen))
        .order_by(EncryptedMessage.id)
    ).all()
    return list(rows), chosen[-1]
