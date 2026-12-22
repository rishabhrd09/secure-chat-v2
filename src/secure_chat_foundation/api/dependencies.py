"""FastAPI dependencies: the relay's shared state, the database session and the caller.

``create_app`` puts the shared state on ``app.state``; the accessors here give it
types. The dependencies are plain functions, so FastAPI runs them in a worker
thread: opening, using and closing a session never blocks the event loop.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Annotated, cast

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session, sessionmaker
from starlette.requests import HTTPConnection

from secure_chat_foundation.config import Settings

from .auth import device_for_token
from .models import Device
from .rate_limit import FixedWindowLimiter
from .tickets import TicketStore
from .websockets import ConnectionManager

_bearer = HTTPBearer(auto_error=False)


def settings_of(connection: HTTPConnection) -> Settings:
    return cast(Settings, connection.app.state.settings)


def sessions_of(connection: HTTPConnection) -> sessionmaker[Session]:
    return cast("sessionmaker[Session]", connection.app.state.session_factory)


def tickets_of(connection: HTTPConnection) -> TicketStore:
    return cast(TicketStore, connection.app.state.tickets)


def connections_of(connection: HTTPConnection) -> ConnectionManager:
    return cast(ConnectionManager, connection.app.state.connections)


def client_ip(connection: HTTPConnection) -> str:
    """The caller's address; behind a trusted proxy, uvicorn has already resolved it."""
    return connection.client.host if connection.client else "unknown"


def check_rate(connection: HTTPConnection, key: str, *, count: bool = True) -> None:
    """Count a request against ``key``: "<what>:<device>" once a device has signed in.

    Its address does not matter then, or it could start afresh from every new one. Only
    callers without a device are counted by address.
    """
    limiter = cast(FixedWindowLimiter, connection.app.state.limiter)
    limiter.check(key, count=count)


def check_registration_rate(connection: HTTPConnection) -> None:
    limiter = cast(FixedWindowLimiter, connection.app.state.registration_limiter)
    limiter.check(client_ip(connection))


def get_db(request: Request) -> Iterator[Session]:
    """One session per request, closed afterwards; closing rolls back anything uncommitted."""
    session = sessions_of(request)()
    try:
        yield session
    finally:
        session.close()


Db = Annotated[Session, Depends(get_db)]


def current_device(
    request: Request,
    session: Db,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> Device:
    """The device whose bearer token authenticates this request."""
    failures = f"failed-sign-in:{client_ip(request)}"
    # An address that failed too often is refused before the database is asked again.
    check_rate(request, failures, count=False)
    # HTTPBearer returns credentials only for the Bearer scheme.
    device = device_for_token(session, credentials.credentials) if credentials else None
    if device is None:
        check_rate(request, failures)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="missing bearer token" if credentials is None else "invalid bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return device


CurrentDevice = Annotated[Device, Depends(current_device)]
