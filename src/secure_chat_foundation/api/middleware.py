"""ASGI middleware: request IDs, response headers and access logs, and the body limit."""

from __future__ import annotations

import logging
import time

from fastapi.responses import JSONResponse
from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .logs import REQUEST_ID, request_id_from

ACCESS_LOGGER = logging.getLogger("secure_chat_foundation.access")
ERROR_LOGGER = logging.getLogger("secure_chat_foundation.api")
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
    aggregates well and logs less), never headers or bodies. An unexpected error
    becomes a generic 500 here, so it carries the ID and headers too.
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
        response_started = False

        async def send_with_headers(message: Message) -> None:
            nonlocal status, response_started
            if message["type"] == "http.response.start":
                status = message["status"]
                response_started = True
                headers = MutableHeaders(scope=message)
                headers["X-Request-ID"] = request_id
                for name, value in API_RESPONSE_HEADERS.items():
                    headers.setdefault(name, value)
            await send(message)

        try:
            await self.app(scope, receive, send_with_headers)
        except Exception:
            if response_started:
                raise
            # Otherwise Starlette's last-resort 500 is sent from outside this
            # middleware, without the request ID or the headers above.
            ERROR_LOGGER.exception(
                "unhandled error", extra={"request_id": request_id, "event": "unhandled_error"}
            )
            await _error_response(scope, receive, send_with_headers, 500, "internal server error")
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
        refusal = _declared_length_refusal(scope, self.max_bytes)
        if refusal is not None:
            await _error_response(scope, receive, send, *refusal)
            return
        body = _CountedBody(receive, send, self.max_bytes)
        try:
            await self.app(scope, body.receive, body.send)
        except Exception:
            if not body.too_large:
                raise
        if body.too_large and not body.response_started:
            await _error_response(scope, receive, send, 413, "request body too large")


def _declared_length_refusal(scope: Scope, max_bytes: int) -> tuple[int, str] | None:
    """The status and reason to refuse a declared Content-Length with, if any."""
    for name, value in scope["headers"]:
        if name == b"content-length":
            if not value.isdigit():
                return 400, "invalid Content-Length"
            if int(value) > max_bytes:
                return 413, "request body too large"
    return None


class _CountedBody:
    """Counts a body as it arrives, for chunked bodies that declare no length.

    Past the limit the application is told the client left, and its answer is
    dropped, so the middleware can send 413 instead.
    """

    def __init__(self, receive: Receive, send: Send, max_bytes: int) -> None:
        self._receive = receive
        self._send = send
        self._max_bytes = max_bytes
        self._received = 0
        self.too_large = False
        self.response_started = False

    async def receive(self) -> Message:
        if self.too_large:
            return {"type": "http.disconnect"}
        message = await self._receive()
        if message["type"] == "http.request":
            self._received += len(message.get("body", b""))
            if self._received > self._max_bytes:
                self.too_large = True
                return {"type": "http.disconnect"}
        return message

    async def send(self, message: Message) -> None:
        if self.too_large and not self.response_started:
            return
        if message["type"] == "http.response.start":
            self.response_started = True
        await self._send(message)


async def _error_response(
    scope: Scope, receive: Receive, send: Send, status_code: int, detail: str
) -> None:
    response = JSONResponse(status_code=status_code, content={"detail": detail})
    await response(scope, receive, send)
