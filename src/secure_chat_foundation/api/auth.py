"""High-entropy device-token authentication.

The bootstrap token is generated from 256 bits of randomness, so a fast SHA-256
hash is appropriate for server-side lookup.  This is intentionally not a human
password; passwords would require a slow password hash such as Argon2id.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Device

_bearer = HTTPBearer(auto_error=False)


def issue_device_token() -> tuple[str, str]:
    token = secrets.token_urlsafe(32)
    return token, token_digest(token)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


BearerCredentials = Annotated[
    HTTPAuthorizationCredentials | None,
    Depends(_bearer),
]


def authenticated_device(
    request: Request,
    credentials: BearerCredentials,
) -> Device:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="missing bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    session: Session = request.state.db
    digest = token_digest(credentials.credentials)
    device = session.scalar(select(Device).where(Device.token_hash == digest))
    if device is None or device.revoked:
        # A single response avoids revealing whether a token maps to a revoked device.
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    # Constant-time equality is defensive even though the database selected the digest.
    if not hmac.compare_digest(device.token_hash, digest):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid token")
    return device
