"""The relay's main write path: accept one envelope for delivery.

Plain synchronous code. The relay runs it in a worker thread, so the event loop
keeps serving other requests and WebSockets while the database works.
"""

from __future__ import annotations

import hmac
import json
from dataclasses import dataclass

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from secure_chat_foundation.crypto.encoding import b64decode
from secure_chat_foundation.crypto.identity import PublicBundle
from secure_chat_foundation.crypto.session import EncryptedEnvelope, SessionInit

from .audit import record_audit
from .models import Device, EncryptedMessage
from .schemas import MessageCreateRequest, envelope_digest


@dataclass(frozen=True)
class Accepted:
    message_id: int
    duplicate: bool
    recipient_device_id: str


def accept_message(
    session: Session,
    payload: MessageCreateRequest,
    sender: Device,
    *,
    max_ciphertext_bytes: int,
) -> Accepted:
    """Authorise, check and store an envelope. Idempotent per (sender, client_message_id)."""
    if payload.sender_device_id != sender.id:
        record_audit(
            session,
            event_type="message_send",
            outcome="denied_sender_mismatch",
            actor_device_id=sender.id,
        )
        session.commit()
        raise HTTPException(status_code=403, detail="sender does not match authenticated device")
    recipient = session.get(Device, payload.recipient_device_id)
    if recipient is None:
        raise HTTPException(status_code=404, detail="recipient device not found")
    if recipient.revoked:
        raise HTTPException(status_code=410, detail="recipient device has been revoked")
    if recipient.id == sender.id:
        raise HTTPException(status_code=422, detail="sender and recipient must be different")
    if len(b64decode(payload.ciphertext_b64)) > max_ciphertext_bytes:
        raise HTTPException(status_code=413, detail="ciphertext exceeds configured size limit")
    envelope = payload.as_envelope()
    if envelope.session_init is not None:
        _check_session_init(envelope, envelope.session_init, sender)

    digest = envelope_digest(payload)
    existing = session.scalar(
        select(EncryptedMessage).where(
            EncryptedMessage.sender_device_id == sender.id,
            EncryptedMessage.client_message_id == payload.client_message_id,
        )
    )
    if existing is not None:
        # Compare digests, not ciphertext: delivered rows no longer hold content.
        if existing.envelope_sha256 is None or not hmac.compare_digest(
            existing.envelope_sha256, digest
        ):
            raise HTTPException(
                status_code=409,
                detail="client_message_id was already used with different content",
            )
        return Accepted(existing.id, duplicate=True, recipient_device_id=recipient.id)

    row = EncryptedMessage(
        version=payload.version,
        client_message_id=payload.client_message_id,
        session_id=payload.session_id,
        sender_device_id=payload.sender_device_id,
        recipient_device_id=payload.recipient_device_id,
        message_number=payload.message_number,
        nonce_b64=payload.nonce_b64,
        ciphertext_b64=payload.ciphertext_b64,
        session_init_json=(
            json.dumps(payload.session_init.model_dump(), sort_keys=True)
            if payload.session_init is not None
            else None
        ),
        envelope_sha256=digest,
    )
    session.add(row)
    record_audit(
        session,
        event_type="message_queued",
        outcome="success",
        actor_device_id=sender.id,
        resource_id=payload.client_message_id,
    )
    try:
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(
            status_code=409, detail="duplicate or conflicting ratchet message number"
        ) from exc
    return Accepted(row.id, duplicate=False, recipient_device_id=recipient.id)


def _check_session_init(envelope: EncryptedEnvelope, init: SessionInit, sender: Device) -> None:
    """The session start must belong to this envelope and be signed by its sender."""
    if envelope.message_number != 0:
        raise HTTPException(status_code=422, detail="session_init is allowed only on message 0")
    if init.session_id != envelope.session_id:
        raise HTTPException(status_code=422, detail="session_init session_id mismatch")
    if init.initiator_device_id != envelope.sender_device_id:
        raise HTTPException(status_code=422, detail="session_init initiator mismatch")
    if init.responder_device_id != envelope.recipient_device_id:
        raise HTTPException(status_code=422, detail="session_init responder mismatch")
    init.verify(
        PublicBundle(
            device_id=sender.id,
            agreement_public_key_b64=sender.agreement_public_key_b64,
            signing_public_key_b64=sender.signing_public_key_b64,
            bundle_signature_b64=sender.bundle_signature_b64,
        )
    )
