"""Validated REST payloads for the ciphertext relay."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator, model_validator

from secure_chat_foundation.crypto.encoding import EncodingError, b64decode
from secure_chat_foundation.crypto.identity import PublicBundle
from secure_chat_foundation.crypto.session import EncryptedEnvelope
from secure_chat_foundation.dispositions import Disposition, RejectReason

from .models import EncryptedMessage

DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,63}$")
# Canonical lowercase UUID text, exactly as clients generate it. The value is bound
# into the AEAD associated data, so a second spelling of the same UUID is refused.
UUID_RE = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"


def _base64_of(length: int) -> AfterValidator:
    """Standard Base64 that decodes to exactly ``length`` bytes."""

    def check(value: str) -> str:
        try:
            b64decode(value, expected_length=length)
        except EncodingError as exc:
            raise ValueError(str(exc)) from exc
        return value

    return AfterValidator(check)


# Every field is bounded before anything else looks at it, so an oversized value is a
# validation error (422), never a database error. Lengths cap the text before decoding.
Uuid = Annotated[str, Field(pattern=UUID_RE)]
DeviceId = Annotated[str, Field(min_length=3, max_length=64, pattern=DEVICE_ID_RE.pattern)]
Key32 = Annotated[str, Field(max_length=64), _base64_of(32)]
Signature64 = Annotated[str, Field(max_length=128), _base64_of(64)]
Nonce12 = Annotated[str, Field(max_length=32), _base64_of(12)]


class StrictModel(BaseModel):
    # The text of a validation error can reach the log, so it must not quote the input.
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class DeviceRegisterRequest(StrictModel):
    device_id: DeviceId
    agreement_public_key_b64: Key32
    signing_public_key_b64: Key32
    bundle_signature_b64: Signature64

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
    version: Literal[1] = 1
    session_id: Uuid
    initiator_device_id: DeviceId
    responder_device_id: DeviceId
    ephemeral_public_key_b64: Key32
    signature_b64: Signature64


class MessageCreateRequest(StrictModel):
    version: Literal[1] = 1
    client_message_id: Uuid
    session_id: Uuid
    sender_device_id: DeviceId
    recipient_device_id: DeviceId
    message_number: int = Field(ge=0, le=2**31 - 1)
    nonce_b64: Nonce12
    ciphertext_b64: str
    session_init: SessionInitPayload | None = None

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

    @classmethod
    def from_row(cls, row: EncryptedMessage) -> StoredEnvelopeResponse:
        """A queued envelope as its recipient fetches it.

        The columns are wider than the model (any version, nullable content), so the
        row is validated rather than trusted: a purged row cannot be served.
        """
        return cls.model_validate(
            {
                "message_id": row.id,
                "version": row.version,
                "client_message_id": row.client_message_id,
                "session_id": row.session_id,
                "sender_device_id": row.sender_device_id,
                "recipient_device_id": row.recipient_device_id,
                "message_number": row.message_number,
                "nonce_b64": row.nonce_b64,
                "ciphertext_b64": row.ciphertext_b64,
                "session_init": (
                    json.loads(row.session_init_json) if row.session_init_json else None
                ),
                "created_at": row.created_at,
            }
        )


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


def envelope_digest(payload: MessageCreateRequest) -> str:
    """SHA-256 over the canonical envelope, used for idempotent retries."""
    canonical = json.dumps(
        payload.model_dump(exclude_none=True), sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
