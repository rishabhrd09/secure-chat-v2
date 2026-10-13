"""Device revocation, shared by the self-service endpoint and the operator CLI."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import AuditEvent, Device, EncryptedMessage, utc_now
from .retention import purge_content

OPERATOR_REASONS = ("lost", "compromised", "retired", "policy")


def revoke_device(session: Session, device: Device, *, revoked_by: str, reason: str) -> int:
    """Revoke a device and purge ciphertext it can no longer fetch.

    Returns the number of queued messages purged.  The bearer token stops working
    immediately (authentication checks ``revoked``), and the device ID can never be
    registered again.
    """
    now = utc_now()
    device.revoked = True
    device.revoked_at = now
    device.revoked_reason = f"{revoked_by}:{reason}"
    pending = session.scalars(
        select(EncryptedMessage).where(
            EncryptedMessage.recipient_device_id == device.id,
            EncryptedMessage.acknowledged_at.is_(None),
            EncryptedMessage.purged_at.is_(None),
        )
    ).all()
    for row in pending:
        purge_content(row, disposition="recipient_revoked", now=now)
    session.add(
        AuditEvent(
            actor_device_id=device.id if revoked_by == "self" else None,
            event_type="device_revoked",
            outcome=f"{revoked_by}:{reason}",
            resource_id=device.id,
        )
    )
    session.commit()
    return len(pending)
