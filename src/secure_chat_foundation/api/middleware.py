"""ASGI middleware: request IDs, response headers and access logs, and the body limit."""

from __future__ import annotations

import logging
import time

from fastapi.responses import JSONResponse
from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .logs import REQUEST_ID, request_id_from

ACCESS_LOGGER = logging.getLogger("secure_chat_foundation.access")
# Probes are polled every few seconds; successful ones are not worth a log line.
PROBE_PATHS = frozenset({"/healthz", "/readyz"})
API_RESPONSE_HEADERS = {
    # Responses can carry bearer tokens and ciphertext: never cache them.
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


class EdgeMiddleware:
    """Give every request an ID, add the API's security headers, log one access line.

    The access line holds the route template rather than the raw path (it
    aggregates well and logs less), never headers or bodies.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request_id = request_id_from(Headers(scope=scope).get("x-request-id"))
        token = REQUEST_ID.set(request_id)
        started = time.perf_counter()
        status = 500

        async def send_with_headers(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                headers = MutableHeaders(scope=message)
                headers["X-Request-ID"] = request_id
                for name, value in API_RESPONSE_HEADERS.items():
                    headers.setdefault(name, value)
            await send(message)

        try:
            await self.app(scope, receive, send_with_headers)
        finally:
            if scope["path"] not in PROBE_PATHS or status >= 400:
                client = scope.get("client")
                ACCESS_LOGGER.info(
                    "request",
                    extra={
                        "request_id": request_id,
                        "event": "http_request",
                        "method": scope["method"],
                        "route": getattr(scope.get("route"), "path", "unmatched"),
                        "status": status,
                        "duration_ms": round((time.perf_counter() - started) * 1000, 1),
                        "client_ip": client[0] if client else None,
                    },
                )
            REQUEST_ID.reset(token)


class BodySizeLimit:
    """Refuse request bodies over a limit before the application buffers them.

    The edge proxy enforces the same limit in production. This keeps the relay
    safe when it is reached directly: in development, or behind a proxy that
    was misconfigured.
    """

    def __init__(self, app: ASGIApp, *, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        for name, value in scope["headers"]:
            if name == b"content-length":
                if not value.isdigit():
                    await _error_response(scope, receive, send, 400, "invalid Content-Length")
                    return
                if int(value) > self.max_bytes:
                    await _error_response(scope, receive, send, 413, "request body too large")
                    return
        # Chunked bodies have no Content-Length: count the bytes as they arrive. Past
        # the limit the app is told the client left, and its answer is replaced by 413.
        received = 0
        too_large = False
        response_started = False

        async def limited_receive() -> Message:
            nonlocal received, too_large
            if too_large:
                return {"type": "http.disconnect"}
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    too_large = True
                    return {"type": "http.disconnect"}
            return message

        async def guarded_send(message: Message) -> None:
            nonlocal response_started
            if too_large and not response_started:
                return
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, guarded_send)
        except Exception:
            if not too_large:
                raise
        if too_large and not response_started:
            await _error_response(scope, receive, send, 413, "request body too large")


async def _error_response(
    scope: Scope, receive: Receive, send: Send, status_code: int, detail: str
) -> None:
    response = JSONResponse(status_code=status_code, content={"detail": detail})
    await response(scope, receive, send)
