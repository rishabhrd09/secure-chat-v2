"""Device revocation, shared by the self-service endpoint and the operator CLI."""

from __future__ import annotations

from sqlalchemy.orm import Session

from .audit import record_audit
from .models import Device, utc_now

OPERATOR_REASONS = ("lost", "compromised", "retired", "policy")


def revoke_device(session: Session, device: Device, *, revoked_by: str, reason: str) -> None:
    """Revoke a device: its token stops working at once, and its ID is never free again.

    This is committed on its own. The callers purge the device's messages afterwards
    (``retention.purge_revoked``), because that can take a while or fail, and neither may
    keep a stolen token alive.
    """
    device.revoked = True
    device.revoked_at = utc_now()
    device.revoked_reason = f"{revoked_by}:{reason}"
    record_audit(
        session,
        event_type="device_revoked",
        outcome=f"{revoked_by}:{reason}",
        actor_device_id=device.id if revoked_by == "self" else None,
        resource_id=device.id,
    )
    session.commit()
