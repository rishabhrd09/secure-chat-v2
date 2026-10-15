"""Device bearer tokens: issued once, stored only as a SHA-256 digest.

A token carries 256 bits of randomness, so a fast hash is the right choice for
lookup. This is not a human password; passwords would need a slow hash such as
Argon2id.
"""

from __future__ import annotations

import hashlib
import secrets

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Device


def issue_device_token() -> tuple[str, str]:
    """A new token and the digest to store; the token itself is shown only once."""
    token = secrets.token_urlsafe(32)
    return token, token_digest(token)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def device_for_token(session: Session, token: str) -> Device | None:
    """The active device holding this token. Revoked and unknown tokens look the same.

    The lookup is by digest, so its timing can only reveal something about a digest,
    and choosing a token whose digest matches is a preimage attack on SHA-256.
    """
    device = session.scalar(select(Device).where(Device.token_hash == token_digest(token)))
    if device is None or device.revoked:
        return None
    return device
