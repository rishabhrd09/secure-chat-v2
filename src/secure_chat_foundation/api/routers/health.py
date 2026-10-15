"""Liveness and readiness probes for the container runtime and the edge proxy."""

from __future__ import annotations

import logging

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from ..db import ping
from ..dependencies import Db

LOGGER = logging.getLogger("secure_chat_foundation.api")

router = APIRouter(tags=["health"])


@router.get("/healthz")
def healthz() -> dict[str, str]:
    """Liveness: the process is serving requests."""
    return {"status": "ok"}


@router.get("/readyz")
def readyz(session: Db) -> JSONResponse:
    """Readiness: the database answers. Failure details stay in the server log."""
    try:
        ping(session)
    except SQLAlchemyError as exc:
        LOGGER.warning(
            "readiness check failed",
            extra={"event": "readiness", "outcome": type(exc).__name__},
        )
        return JSONResponse(status_code=503, content={"status": "unavailable"})
    return JSONResponse(content={"status": "ready"})
