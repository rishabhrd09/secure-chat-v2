"""Authenticated session establishment and per-message AEAD protection.

This module is a deliberately small educational protocol used by the portfolio
project.  It demonstrates the mechanics that interviewers expect a Python
security engineer to understand:

* separate signing and key-agreement identities;
* an authenticated X25519 session-init message;
* HKDF-based root/directional key separation;
* a one-way symmetric KDF chain that yields one key per message;
* AES-GCM with authenticated metadata (AAD);
* bounded out-of-order delivery and replay rejection;
* state commitment only after successful AEAD authentication.

It is **not** the Signal protocol and does not provide the full Double Ratchet,
asynchronous prekeys, or post-compromise security.  In particular, the
responder's long-term X25519 key participates in the initial agreement, so a
later compromise of that key may expose recorded sessions.  Production secure
messaging should integrate a reviewed protocol implementation such as
libsignal rather than extending this teaching protocol.
"""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import dataclass
from typing import Any, Literal, cast

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .encoding import b64decode, b64encode
from .identity import PROTOCOL_LABEL, IdentityKeyPair, PublicBundle
from .kdf import derive_directional_chain_key, derive_root_key
from .ratchet import ReceivingChain, SendingChain

Role = Literal["initiator", "responder"]


class SessionError(Exception):
    """Base class for session and envelope errors."""


class AuthenticationFailed(SessionError):
    """Raised when a signature or AEAD authentication tag is invalid."""


class EnvelopeMismatch(SessionError):
    """Raised when an envelope does not belong to this session/device pair."""


@dataclass(frozen=True)
class SessionInit:
    """Signed metadata that authenticates the initiator's ephemeral key share."""

    version: int
    session_id: str
    initiator_device_id: str
    responder_device_id: str
    ephemeral_public_key_b64: str
    signature_b64: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "session_id": self.session_id,
            "initiator_device_id": self.initiator_device_id,
            "responder_device_id": self.responder_device_id,
            "ephemeral_public_key_b64": self.ephemeral_public_key_b64,
            "signature_b64": self.signature_b64,
        }

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> SessionInit:
        return cls(
            version=int(value["version"]),
            session_id=str(value["session_id"]),
            initiator_device_id=str(value["initiator_device_id"]),
            responder_device_id=str(value["responder_device_id"]),
            ephemeral_public_key_b64=str(value["ephemeral_public_key_b64"]),
            signature_b64=str(value["signature_b64"]),
        )

    def verify(self, initiator_bundle: PublicBundle) -> None:
        if self.version != 1:
            raise SessionError(f"unsupported session-init version: {self.version}")
        _validate_uuid(self.session_id, field="session_id")
        if initiator_bundle.device_id != self.initiator_device_id:
            raise EnvelopeMismatch("session-init initiator does not match pinned peer bundle")
        initiator_bundle.verify_self_signature()
        try:
            initiator_bundle.signing_public_key.verify(
                b64decode(self.signature_b64, expected_length=64),
                _session_init_payload(self),
            )
        except InvalidSignature as exc:
            raise AuthenticationFailed("session-init signature is invalid") from exc


@dataclass(frozen=True)
class EncryptedEnvelope:
    """Opaque message representation accepted by the relay service."""

    version: int
    client_message_id: str
    session_id: str
    sender_device_id: str
    recipient_device_id: str
    message_number: int
    nonce_b64: str
    ciphertext_b64: str
    session_init: SessionInit | None = None

    def as_dict(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            "version": self.version,
            "client_message_id": self.client_message_id,
            "session_id": self.session_id,
            "sender_device_id": self.sender_device_id,
            "recipient_device_id": self.recipient_device_id,
            "message_number": self.message_number,
            "nonce_b64": self.nonce_b64,
            "ciphertext_b64": self.ciphertext_b64,
        }
        if self.session_init is not None:
            body["session_init"] = self.session_init.as_dict()
        return body

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> EncryptedEnvelope:
        session_init_value = value.get("session_init")
        return cls(
            version=int(value["version"]),
            client_message_id=str(value["client_message_id"]),
            session_id=str(value["session_id"]),
            sender_device_id=str(value["sender_device_id"]),
            recipient_device_id=str(value["recipient_device_id"]),
            message_number=int(value["message_number"]),
            nonce_b64=str(value["nonce_b64"]),
            ciphertext_b64=str(value["ciphertext_b64"]),
            session_init=(
                SessionInit.from_dict(dict(session_init_value))
                if session_init_value is not None
                else None
            ),
        )


@dataclass
class SessionState:
    """Persistent state for one pairwise educational E2EE session."""

    session_id: str
    role: Role
    initiator_device_id: str
    responder_device_id: str
    sending_chain: SendingChain
    receiving_chain: ReceivingChain
    pending_session_init: SessionInit | None = None

    @property
    def local_device_id(self) -> str:
        return (
            self.initiator_device_id
            if self.role == "initiator"
            else self.responder_device_id
        )

    @property
    def peer_device_id(self) -> str:
        return (
            self.responder_device_id
            if self.role == "initiator"
            else self.initiator_device_id
        )

    @classmethod
    def initiate(
        cls,
        identity: IdentityKeyPair,
        responder_bundle: PublicBundle,
        *,
        session_id: str | None = None,
    ) -> SessionState:
        """Create a signed ephemeral session-init and local ratchet state."""
        responder_bundle.verify_self_signature()
        if identity.device_id == responder_bundle.device_id:
            raise SessionError("cannot create a session with the same device")

        chosen_session_id = session_id or str(uuid.uuid4())
        _validate_uuid(chosen_session_id, field="session_id")
        ephemeral_private = X25519PrivateKey.generate()
        ephemeral_public = ephemeral_private.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
        unsigned = SessionInit(
            version=1,
            session_id=chosen_session_id,
            initiator_device_id=identity.device_id,
            responder_device_id=responder_bundle.device_id,
            ephemeral_public_key_b64=b64encode(ephemeral_public),
            signature_b64="",
        )
        signature = identity.signing_private_key.sign(_session_init_payload(unsigned))
        session_init = SessionInit(
            **{**unsigned.as_dict(), "signature_b64": b64encode(signature)}
        )
        shared_secret = ephemeral_private.exchange(responder_bundle.agreement_public_key)
        root_key = derive_root_key(shared_secret, chosen_session_id)
        return cls._from_root(
            root_key=root_key,
            session_id=chosen_session_id,
            role="initiator",
            initiator_device_id=identity.device_id,
            responder_device_id=responder_bundle.device_id,
            pending_session_init=session_init,
        )

    @classmethod
    def accept(
        cls,
        identity: IdentityKeyPair,
        initiator_bundle: PublicBundle,
        session_init: SessionInit,
    ) -> SessionState:
        """Verify an incoming session-init and create matching ratchet state."""
        session_init.verify(initiator_bundle)
        if session_init.responder_device_id != identity.device_id:
            raise EnvelopeMismatch("session-init was addressed to another device")
        ephemeral_public = X25519PublicKey.from_public_bytes(
            b64decode(session_init.ephemeral_public_key_b64, expected_length=32)
        )
        shared_secret = identity.agreement_private_key.exchange(ephemeral_public)
        root_key = derive_root_key(shared_secret, session_init.session_id)
        return cls._from_root(
            root_key=root_key,
            session_id=session_init.session_id,
            role="responder",
            initiator_device_id=session_init.initiator_device_id,
            responder_device_id=session_init.responder_device_id,
            pending_session_init=None,
        )

    @classmethod
    def _from_root(
        cls,
        *,
        root_key: bytes,
        session_id: str,
        role: Role,
        initiator_device_id: str,
        responder_device_id: str,
        pending_session_init: SessionInit | None,
    ) -> SessionState:
        initiator_to_responder = derive_directional_chain_key(
            root_key,
            sender_device_id=initiator_device_id,
            recipient_device_id=responder_device_id,
        )
        responder_to_initiator = derive_directional_chain_key(
            root_key,
            sender_device_id=responder_device_id,
            recipient_device_id=initiator_device_id,
        )
        if role == "initiator":
            send_key, receive_key = initiator_to_responder, responder_to_initiator
        else:
            send_key, receive_key = responder_to_initiator, initiator_to_responder
        return cls(
            session_id=session_id,
            role=role,
            initiator_device_id=initiator_device_id,
            responder_device_id=responder_device_id,
            sending_chain=SendingChain(send_key),
            receiving_chain=ReceivingChain(receive_key),
            pending_session_init=pending_session_init,
        )

    def encrypt(
        self,
        plaintext: bytes,
        *,
        client_message_id: str | None = None,
    ) -> EncryptedEnvelope:
        """Encrypt one message with a fresh ratchet-derived AES-GCM key."""
        message_id = client_message_id or str(uuid.uuid4())
        _validate_uuid(message_id, field="client_message_id")
        message_number, message_key = self.sending_chain.next_key()
        nonce = os.urandom(12)
        header: dict[str, Any] = {
            "version": 1,
            "client_message_id": message_id,
            "session_id": self.session_id,
            "sender_device_id": self.local_device_id,
            "recipient_device_id": self.peer_device_id,
            "message_number": message_number,
        }
        ciphertext = AESGCM(message_key).encrypt(nonce, plaintext, _aad(header))
        envelope = EncryptedEnvelope(
            version=1,
            client_message_id=message_id,
            session_id=self.session_id,
            sender_device_id=self.local_device_id,
            recipient_device_id=self.peer_device_id,
            message_number=message_number,
            nonce_b64=b64encode(nonce),
            ciphertext_b64=b64encode(ciphertext),
            session_init=self.pending_session_init,
        )
        self.pending_session_init = None
        return envelope

    def decrypt(self, envelope: EncryptedEnvelope) -> bytes:
        """Authenticate and decrypt an envelope, committing state on success."""
        self._validate_envelope(envelope)
        message_key, candidate = self.receiving_chain.preview_key(envelope.message_number)
        header = {
            "version": envelope.version,
            "client_message_id": envelope.client_message_id,
            "session_id": envelope.session_id,
            "sender_device_id": envelope.sender_device_id,
            "recipient_device_id": envelope.recipient_device_id,
            "message_number": envelope.message_number,
        }
        try:
            plaintext = AESGCM(message_key).decrypt(
                b64decode(envelope.nonce_b64, expected_length=12),
                b64decode(envelope.ciphertext_b64),
                _aad(header),
            )
        except InvalidTag as exc:
            raise AuthenticationFailed("message authentication failed") from exc
        self.receiving_chain.commit(candidate)
        return plaintext

    def _validate_envelope(self, envelope: EncryptedEnvelope) -> None:
        if envelope.version != 1:
            raise EnvelopeMismatch(f"unsupported envelope version: {envelope.version}")
        _validate_uuid(envelope.client_message_id, field="client_message_id")
        if envelope.session_id != self.session_id:
            raise EnvelopeMismatch("envelope belongs to another session")
        if envelope.sender_device_id != self.peer_device_id:
            raise EnvelopeMismatch("unexpected sender device")
        if envelope.recipient_device_id != self.local_device_id:
            raise EnvelopeMismatch("envelope addressed to another device")
        if envelope.message_number < 0:
            raise EnvelopeMismatch("message number cannot be negative")

    def to_dict(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            "session_id": self.session_id,
            "role": self.role,
            "initiator_device_id": self.initiator_device_id,
            "responder_device_id": self.responder_device_id,
            "sending_chain": self.sending_chain.to_dict(),
            "receiving_chain": self.receiving_chain.to_dict(),
        }
        if self.pending_session_init is not None:
            body["pending_session_init"] = self.pending_session_init.as_dict()
        return body

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> SessionState:
        role = str(value["role"])
        if role not in {"initiator", "responder"}:
            raise SessionError(f"invalid session role: {role}")
        pending_value = value.get("pending_session_init")
        return cls(
            session_id=str(value["session_id"]),
            role=cast(Role, role),
            initiator_device_id=str(value["initiator_device_id"]),
            responder_device_id=str(value["responder_device_id"]),
            sending_chain=SendingChain.from_dict(dict(value["sending_chain"])),
            receiving_chain=ReceivingChain.from_dict(dict(value["receiving_chain"])),
            pending_session_init=(
                SessionInit.from_dict(dict(pending_value))
                if pending_value is not None
                else None
            ),
        )


def _session_init_payload(session_init: SessionInit) -> bytes:
    body = {
        "version": session_init.version,
        "session_id": session_init.session_id,
        "initiator_device_id": session_init.initiator_device_id,
        "responder_device_id": session_init.responder_device_id,
        "ephemeral_public_key_b64": session_init.ephemeral_public_key_b64,
    }
    return PROTOCOL_LABEL + b"|session-init|" + _canonical_json(body)


def _aad(header: dict[str, Any]) -> bytes:
    return PROTOCOL_LABEL + b"|message-aad|" + _canonical_json(header)


def _canonical_json(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _validate_uuid(value: str, *, field: str) -> None:
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError) as exc:
        raise SessionError(f"{field} must be a UUID") from exc
    if str(parsed) != value.lower():
        raise SessionError(f"{field} must use canonical UUID text")
