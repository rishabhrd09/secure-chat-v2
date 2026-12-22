"""Registering a device. Plain synchronous code, run in a worker thread."""

from __future__ import annotations

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .audit import record_audit
from .auth import issue_device_token
from .models import Device
from .schemas import DeviceRegisterRequest


def register_new_device(
    session: Session, payload: DeviceRegisterRequest, *, max_active_devices: int
) -> str:
    """Store a device's public bundle; return its bearer token, which is shown only once."""
    if session.get(Device, payload.device_id) is not None:
        raise HTTPException(status_code=409, detail="device_id is already registered")
    active = session.scalar(select(func.count()).where(Device.revoked.is_(False))) or 0
    if active >= max_active_devices:
        raise HTTPException(status_code=507, detail="this relay has no room for another device")
    token, digest = issue_device_token()
    bundle = payload.as_bundle()
    session.add(
        Device(
            id=bundle.device_id,
            agreement_public_key_b64=bundle.agreement_public_key_b64,
            signing_public_key_b64=bundle.signing_public_key_b64,
            bundle_signature_b64=bundle.bundle_signature_b64,
            token_hash=digest,
        )
    )
    try:
        session.flush()
    except IntegrityError as exc:
        # Two registrations raced for the same ID; the loser gets the usual answer.
        session.rollback()
        raise HTTPException(status_code=409, detail="device_id is already registered") from exc
    record_audit(
        session,
        event_type="device_registered",
        outcome="success",
        actor_device_id=bundle.device_id,
        resource_id=bundle.device_id,
    )
    session.commit()
    return token
