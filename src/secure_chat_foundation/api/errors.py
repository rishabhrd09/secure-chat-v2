"""How errors that are not HTTPException become responses."""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from sqlalchemy.exc import DataError

from secure_chat_foundation.crypto.encoding import EncodingError
from secure_chat_foundation.crypto.session import SessionError

from .rate_limit import RateLimited


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(SessionError)
    @app.exception_handler(EncodingError)
    async def invalid_input(_request: Request, exc: SessionError | EncodingError) -> JSONResponse:
        # Both describe the client's input, never server state, so the message is safe.
        return JSONResponse(status_code=422, content={"detail": str(exc)})

    @app.exception_handler(DataError)
    async def out_of_range(_request: Request, _exc: DataError) -> JSONResponse:
        # Validation should stop such values first; this is the backstop, never a 500.
        return JSONResponse(status_code=422, content={"detail": "a value is out of range"})

    @app.exception_handler(RateLimited)
    async def rate_limited(_request: Request, exc: RateLimited) -> JSONResponse:
        return JSONResponse(
            status_code=429,
            content={"detail": "rate limit exceeded"},
            headers={"Retry-After": str(exc.retry_after)},
        )
