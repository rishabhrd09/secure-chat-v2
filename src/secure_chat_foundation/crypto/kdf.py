"""Key-derivation functions for the educational symmetric ratchet."""

from __future__ import annotations

import hmac
import uuid

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ROOT_INFO = b"secure-chat-foundation/v1/session-root"


def derive_root_key(shared_secret: bytes, session_id: str) -> bytes:
    """Turn an X25519 result into a uniformly distributed session root key."""
    salt = uuid.UUID(session_id).bytes
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=ROOT_INFO,
    ).derive(shared_secret)


def derive_directional_chain_key(
    root_key: bytes,
    *,
    sender_device_id: str,
    recipient_device_id: str,
) -> bytes:
    """Derive an independent chain key for one communication direction."""
    info = (
        b"secure-chat-foundation/v1/chain|"
        + sender_device_id.encode("utf-8")
        + b"->"
        + recipient_device_id.encode("utf-8")
    )
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info,
    ).derive(root_key)


def derive_message_and_next_chain_key(chain_key: bytes) -> tuple[bytes, bytes]:
    """Perform one one-way symmetric-ratchet step.

    Separate constants provide domain separation: the one-time message key is
    not the same value as the next chain key.
    """
    message_key = hmac.digest(chain_key, b"message-key\x01", "sha256")
    next_chain_key = hmac.digest(chain_key, b"next-chain-key\x02", "sha256")
    return message_key, next_chain_key
