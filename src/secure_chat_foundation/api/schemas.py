"""Validated REST payloads for the ciphertext relay."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from secure_chat_foundation.crypto.encoding import EncodingError, b64decode
from secure_chat_foundation.crypto.identity import PublicBundle
from secure_chat_foundation.crypto.session import EncryptedEnvelope, SessionInit
from secure_chat_foundation.dispositions import Disposition, RejectReason

DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,63}$")


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class DeviceRegisterRequest(StrictModel):
    device_id: str = Field(min_length=3, max_length=64)
    agreement_public_key_b64: str
    signing_public_key_b64: str
    bundle_signature_b64: str

    @field_validator("device_id")
    @classmethod
    def validate_device_id(cls, value: str) -> str:
        if not DEVICE_ID_RE.fullmatch(value):
            raise ValueError("device_id may contain letters, digits, dot, underscore, and dash")
        return value

    @model_validator(mode="after")
    def validate_bundle(self) -> DeviceRegisterRequest:
        self.as_bundle().verify_self_signature()
        return self

    def as_bundle(self) -> PublicBundle:
        return PublicBundle(
            device_id=self.device_id,
            agreement_public_key_b64=self.agreement_public_key_b64,
            signing_public_key_b64=self.signing_public_key_b64,
            bundle_signature_b64=self.bundle_signature_b64,
        )


class DeviceRegisterResponse(StrictModel):
    device_id: str
    bearer_token: str


class PublicBundleResponse(StrictModel):
    device_id: str
    agreement_public_key_b64: str
    signing_public_key_b64: str
    bundle_signature_b64: str


class SessionInitPayload(StrictModel):
    version: int = 1
    session_id: str
    initiator_device_id: str
    responder_device_id: str
    ephemeral_public_key_b64: str
    signature_b64: str

    def as_session_init(self) -> SessionInit:
        return SessionInit.from_dict(self.model_dump())


class MessageCreateRequest(StrictModel):
    version: int = 1
    client_message_id: str
    session_id: str
    sender_device_id: str
    recipient_device_id: str
    message_number: int = Field(ge=0, le=2**31 - 1)
    nonce_b64: str
    ciphertext_b64: str
    session_init: SessionInitPayload | None = None

    @field_validator("nonce_b64")
    @classmethod
    def validate_nonce(cls, value: str) -> str:
        try:
            b64decode(value, expected_length=12)
        except EncodingError as exc:
            raise ValueError(str(exc)) from exc
        return value

    @field_validator("ciphertext_b64")
    @classmethod
    def validate_ciphertext(cls, value: str) -> str:
        try:
            decoded = b64decode(value)
        except EncodingError as exc:
            raise ValueError(str(exc)) from exc
        if len(decoded) < 16:
            raise ValueError("AES-GCM ciphertext must include a 16-byte authentication tag")
        return value

    def as_envelope(self) -> EncryptedEnvelope:
        return EncryptedEnvelope.from_dict(self.model_dump(exclude_none=True))


class MessageAcceptedResponse(StrictModel):
    message_id: int
    duplicate: bool


class StoredEnvelopeResponse(MessageCreateRequest):
    message_id: int
    created_at: datetime


class InboxResponse(StrictModel):
    messages: list[StoredEnvelopeResponse]
    next_cursor: int


class AckRequest(StrictModel):
    """Optional ack body; an empty body means the message was delivered."""

    disposition: Disposition = "delivered"
    reason: RejectReason | None = None

    @model_validator(mode="after")
    def validate_reason(self) -> AckRequest:
        if self.disposition == "rejected" and self.reason is None:
            raise ValueError("a rejected message needs a reason")
        if self.disposition == "delivered" and self.reason is not None:
            raise ValueError("a delivered message must not carry a rejection reason")
        return self


class AckResponse(StrictModel):
    message_id: int
    acknowledged: bool


class RevokeRequest(StrictModel):
    reason: Literal["retired", "compromised"] = "retired"


class RevokeResponse(StrictModel):
    device_id: str
    revoked: bool
    purged_messages: int


class WebSocketTicketResponse(StrictModel):
    ticket: str
    expires_in_seconds: int


class ErrorResponse(StrictModel):
    detail: str


def envelope_digest(payload: MessageCreateRequest) -> str:
    """SHA-256 over the canonical envelope, used for idempotent retries."""
    canonical = json.dumps(
        payload.model_dump(exclude_none=True), sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def envelope_payload_from_row(row: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "message_id": row.id,
        "version": row.version,
        "client_message_id": row.client_message_id,
        "session_id": row.session_id,
        "sender_device_id": row.sender_device_id,
        "recipient_device_id": row.recipient_device_id,
        "message_number": row.message_number,
        "nonce_b64": row.nonce_b64,
        "ciphertext_b64": row.ciphertext_b64,
        "created_at": row.created_at,
    }
    if row.session_init_json:
        body["session_init"] = json.loads(row.session_init_json)
    return body
