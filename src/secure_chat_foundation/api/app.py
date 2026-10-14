"""FastAPI ciphertext relay for the Secure Chat Foundation portfolio project."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import logging.config
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from typing import Annotated, Any

import uvicorn
from fastapi import (
    Body,
    Depends,
    FastAPI,
    HTTPException,
    Query,
    Request,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.middleware.base import RequestResponseEndpoint
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from secure_chat_foundation import __version__
from secure_chat_foundation.config import InsecureConfiguration, Settings
from secure_chat_foundation.crypto.encoding import b64decode
from secure_chat_foundation.crypto.identity import PublicBundle
from secure_chat_foundation.crypto.session import SessionError

from .audit import record_audit
from .auth import authenticated_device, issue_device_token
from .db import create_database_engine, create_session_factory, initialise_database, ping
from .logs import REQUEST_ID, logging_config, request_id_from
from .models import Device, EncryptedMessage, utc_now
from .rate_limit import FixedWindowLimiter
from .retention import PurgeResult, purge_content, purge_expired
from .revocation import revoke_device
from .schemas import (
    AckRequest,
    AckResponse,
    DeviceRegisterRequest,
    DeviceRegisterResponse,
    InboxResponse,
    MessageAcceptedResponse,
    MessageCreateRequest,
    PublicBundleResponse,
    RevokeRequest,
    RevokeResponse,
    StoredEnvelopeResponse,
    WebSocketTicketResponse,
    envelope_digest,
    envelope_payload_from_row,
)
from .tickets import TicketStore
from .websockets import ConnectionManager

LOGGER = logging.getLogger("secure_chat_foundation.api")
ACCESS_LOGGER = logging.getLogger("secure_chat_foundation.access")

AuthenticatedDevice = Annotated[Device, Depends(authenticated_device)]
InboxCursor = Annotated[int, Query(ge=0)]
InboxLimit = Annotated[int, Query(alias="limit", ge=1, le=100)]
MAX_TICKET_LENGTH = 128
# A header name, not a secret.
INVITE_TOKEN_HEADER = "X-Invite-Token"  # noqa: S105  # nosec B105
# Auth and ping frames are tiny; refuse anything larger before it is buffered.
WEBSOCKET_MAX_FRAME_BYTES = 64 * 1024
# Probes are polled every few seconds; successful ones are not worth a log line.
PROBE_PATHS = frozenset({"/healthz", "/readyz"})
API_RESPONSE_HEADERS = {
    # Responses can carry bearer tokens and ciphertext: never cache them.
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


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


def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode("utf-8")).digest()


def create_app(settings: Settings | None = None) -> FastAPI:
    chosen = settings or Settings.from_env()
    chosen.require_safe_for_environment()
    engine = create_database_engine(chosen.database_url)
    session_factory = create_session_factory(engine)

    def purge_once() -> PurgeResult:
        with session_factory() as session:
            return purge_expired(
                session,
                undelivered_ttl_days=chosen.undelivered_ttl_days,
                tombstone_ttl_days=chosen.tombstone_ttl_days,
            )

    async def purge_periodically() -> None:
        while True:
            try:
                result = await asyncio.to_thread(purge_once)
                LOGGER.info(
                    "retention purge finished",
                    extra={
                        "event": "retention_purge",
                        "expired_undelivered": result.expired_undelivered,
                        "deleted_tombstones": result.deleted_tombstones,
                    },
                )
            except Exception:
                # Keep the loop alive; the next run retries.
                LOGGER.exception("retention purge failed", extra={"event": "retention_purge"})
            await asyncio.sleep(chosen.purge_interval_seconds)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        initialise_database(engine, auto_migrate=chosen.migrate_on_startup)
        purger = (
            asyncio.create_task(purge_periodically()) if chosen.purge_interval_seconds else None
        )
        LOGGER.info(
            "relay started",
            extra={"event": "startup", "outcome": chosen.environment},
        )
        try:
            yield
        finally:
            if purger is not None:
                purger.cancel()
                with suppress(asyncio.CancelledError):
                    await purger
            engine.dispose()

    app = FastAPI(
        title="Secure Chat Foundation Ciphertext Relay",
        version=__version__,
        description=(
            "A server-blind educational relay: public device bundles, opaque encrypted "
            "envelopes, BOLA-safe inbox access, idempotency, and WebSocket notifications."
        ),
        lifespan=lifespan,
        docs_url="/docs" if chosen.docs_enabled else None,
        redoc_url="/redoc" if chosen.docs_enabled else None,
        openapi_url="/openapi.json" if chosen.docs_enabled else None,
    )
    app.state.settings = chosen
    app.state.session_factory = session_factory
    app.state.purge_once = purge_once
    app.state.tickets = TicketStore(chosen.websocket_ticket_ttl_seconds)
    app.state.connections = ConnectionManager()
    app.state.limiter = FixedWindowLimiter(
        requests=chosen.rate_limit_requests,
        window_seconds=chosen.rate_limit_window_seconds,
    )
    app.state.registration_limiter = FixedWindowLimiter(
        requests=chosen.registration_rate_limit,
        window_seconds=chosen.rate_limit_window_seconds,
    )

    # Middleware added later wraps middleware added earlier, so the order of the
    # request through the stack is: edge (request ID, headers, access log), body
    # size limit, database session, route.
    @app.middleware("http")
    async def database_session_middleware(
        request: Request,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        session: Session = session_factory()
        request.state.db = session
        try:
            response = await call_next(request)
            return response
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    app.add_middleware(BodySizeLimit, max_bytes=chosen.max_request_bytes)

    @app.middleware("http")
    async def edge_middleware(request: Request, call_next: RequestResponseEndpoint) -> Response:
        request_id = request_id_from(request.headers.get("x-request-id"))
        token = REQUEST_ID.set(request_id)
        started = time.perf_counter()
        status = 500
        try:
            response = await call_next(request)
            status = response.status_code
            response.headers["X-Request-ID"] = request_id
            for name, value in API_RESPONSE_HEADERS.items():
                response.headers.setdefault(name, value)
            return response
        finally:
            if request.url.path not in PROBE_PATHS or status >= 400:
                route = request.scope.get("route")
                ACCESS_LOGGER.info(
                    "request",
                    extra={
                        "request_id": request_id,
                        "event": "http_request",
                        "method": request.method,
                        # The template, not the raw path: aggregates well, logs less.
                        "route": getattr(route, "path", "unmatched"),
                        "status": status,
                        "duration_ms": round((time.perf_counter() - started) * 1000, 1),
                        "client_ip": request.client.host if request.client else None,
                    },
                )
            REQUEST_ID.reset(token)

    @app.exception_handler(SessionError)
    async def session_error_handler(_request: Request, exc: SessionError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"detail": str(exc)})

    def limit(request: Request, key: str) -> None:
        client_ip = request.client.host if request.client else "unknown"
        app.state.limiter.check(f"{client_ip}:{key}")

    def check_registration_allowed(request: Request) -> None:
        """Rate limit, then the invite check. Runs before the body is even read."""
        client_ip = request.client.host if request.client else "unknown"
        app.state.registration_limiter.check(f"{client_ip}:register")
        expected = chosen.invite_token
        if expected is None:
            return
        provided = request.headers.get(INVITE_TOKEN_HEADER, "")
        # Comparing digests keeps the comparison constant-time and length-independent.
        if not hmac.compare_digest(_digest(provided), _digest(expected)):
            session: Session = request.state.db
            record_audit(session, event_type="device_registered", outcome="denied_invite")
            session.commit()
            raise HTTPException(
                status_code=403, detail="registration requires a valid invite token"
            )

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        """Liveness: the process is serving requests."""
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz(request: Request) -> JSONResponse:
        """Readiness: the database answers. Failure details stay in the server log."""
        try:
            ping(request.state.db)
        except SQLAlchemyError as exc:
            LOGGER.warning(
                "readiness check failed",
                extra={"event": "readiness", "outcome": type(exc).__name__},
            )
            return JSONResponse(status_code=503, content={"status": "unavailable"})
        return JSONResponse(content={"status": "ready"})

    @app.post(
        "/v1/devices/register",
        response_model=DeviceRegisterResponse,
        status_code=201,
        # The body is parsed by hand, after the gate: FastAPI would decode it before
        # running any dependency. This keeps the schema in the OpenAPI document.
        openapi_extra={
            "requestBody": {
                "required": True,
                "content": {
                    "application/json": {"schema": DeviceRegisterRequest.model_json_schema()}
                },
            }
        },
    )
    async def register_device(request: Request) -> DeviceRegisterResponse:
        check_registration_allowed(request)
        try:
            payload = DeviceRegisterRequest.model_validate_json(await request.body())
        except ValidationError as exc:
            errors = exc.errors(include_url=False)
            raise RequestValidationError(
                [{**error, "loc": ("body", *error["loc"])} for error in errors]
            ) from exc
        session: Session = request.state.db
        if session.get(Device, payload.device_id) is not None:
            raise HTTPException(status_code=409, detail="device_id is already registered")
        token, digest = issue_device_token()
        bundle = payload.as_bundle()
        device = Device(
            id=bundle.device_id,
            agreement_public_key_b64=bundle.agreement_public_key_b64,
            signing_public_key_b64=bundle.signing_public_key_b64,
            bundle_signature_b64=bundle.bundle_signature_b64,
            token_hash=digest,
        )
        session.add(device)
        record_audit(
            session,
            event_type="device_registered",
            outcome="success",
            actor_device_id=device.id,
            resource_id=device.id,
        )
        try:
            session.commit()
        except IntegrityError as exc:
            # Two registrations raced for the same ID; the loser gets the usual answer.
            session.rollback()
            raise HTTPException(status_code=409, detail="device_id is already registered") from exc
        return DeviceRegisterResponse(device_id=device.id, bearer_token=token)

    @app.get(
        "/v1/devices/{device_id}/bundle",
        response_model=PublicBundleResponse,
    )
    def get_bundle(
        device_id: str, request: Request, caller: AuthenticatedDevice
    ) -> PublicBundleResponse:
        # Only registered devices may look up keys, so outsiders cannot enumerate members.
        limit(request, f"bundle:{caller.id}")
        session: Session = request.state.db
        device = session.get(Device, device_id)
        if device is None:
            raise HTTPException(status_code=404, detail="device bundle not found")
        if device.revoked:
            raise HTTPException(status_code=410, detail="device has been revoked")
        return PublicBundleResponse(
            device_id=device.id,
            agreement_public_key_b64=device.agreement_public_key_b64,
            signing_public_key_b64=device.signing_public_key_b64,
            bundle_signature_b64=device.bundle_signature_b64,
        )

    @app.post("/v1/devices/me/revoke", response_model=RevokeResponse)
    async def revoke_me(
        request: Request,
        device: AuthenticatedDevice,
        body: Annotated[RevokeRequest | None, Body()] = None,
    ) -> RevokeResponse:
        limit(request, f"revoke:{device.id}")
        session: Session = request.state.db
        reason = (body or RevokeRequest()).reason
        purged = revoke_device(session, device, revoked_by="self", reason=reason)
        await app.state.connections.close_device(device.id, reason="device revoked")
        return RevokeResponse(device_id=device.id, revoked=True, purged_messages=purged)

    @app.post(
        "/v1/messages",
        response_model=MessageAcceptedResponse,
        status_code=202,
    )
    async def post_message(
        payload: MessageCreateRequest,
        request: Request,
        device: AuthenticatedDevice,
    ) -> MessageAcceptedResponse:
        limit(request, f"message:{device.id}")
        session: Session = request.state.db
        if payload.sender_device_id != device.id:
            record_audit(
                session,
                event_type="message_send",
                outcome="denied_sender_mismatch",
                actor_device_id=device.id,
            )
            session.commit()
            raise HTTPException(
                status_code=403,
                detail="sender does not match authenticated device",
            )
        recipient = session.get(Device, payload.recipient_device_id)
        if recipient is None:
            raise HTTPException(status_code=404, detail="recipient device not found")
        if recipient.revoked:
            raise HTTPException(status_code=410, detail="recipient device has been revoked")
        if payload.recipient_device_id == device.id:
            raise HTTPException(status_code=422, detail="sender and recipient must be different")
        ciphertext_size = len(b64decode(payload.ciphertext_b64))
        if ciphertext_size > chosen.max_ciphertext_bytes:
            raise HTTPException(status_code=413, detail="ciphertext exceeds configured size limit")

        envelope = payload.as_envelope()
        if envelope.session_init is not None:
            if envelope.message_number != 0:
                raise HTTPException(
                    status_code=422,
                    detail="session_init is allowed only on message 0",
                )
            if envelope.session_init.session_id != envelope.session_id:
                raise HTTPException(status_code=422, detail="session_init session_id mismatch")
            if envelope.session_init.initiator_device_id != envelope.sender_device_id:
                raise HTTPException(status_code=422, detail="session_init initiator mismatch")
            if envelope.session_init.responder_device_id != envelope.recipient_device_id:
                raise HTTPException(status_code=422, detail="session_init responder mismatch")
            sender_bundle = PublicBundle(
                device_id=device.id,
                agreement_public_key_b64=device.agreement_public_key_b64,
                signing_public_key_b64=device.signing_public_key_b64,
                bundle_signature_b64=device.bundle_signature_b64,
            )
            envelope.session_init.verify(sender_bundle)

        digest = envelope_digest(payload)
        existing = session.scalar(
            select(EncryptedMessage).where(
                EncryptedMessage.sender_device_id == device.id,
                EncryptedMessage.client_message_id == payload.client_message_id,
            )
        )
        if existing is not None:
            # Compare digests, not ciphertext: delivered rows no longer hold content.
            same = existing.envelope_sha256 is not None and hmac.compare_digest(
                existing.envelope_sha256, digest
            )
            if not same:
                raise HTTPException(
                    status_code=409,
                    detail="client_message_id was already used with different content",
                )
            return MessageAcceptedResponse(message_id=existing.id, duplicate=True)

        row = EncryptedMessage(
            version=payload.version,
            client_message_id=payload.client_message_id,
            session_id=payload.session_id,
            sender_device_id=payload.sender_device_id,
            recipient_device_id=payload.recipient_device_id,
            message_number=payload.message_number,
            nonce_b64=payload.nonce_b64,
            ciphertext_b64=payload.ciphertext_b64,
            session_init_json=(
                json.dumps(payload.session_init.model_dump(), sort_keys=True)
                if payload.session_init is not None
                else None
            ),
            envelope_sha256=digest,
        )
        session.add(row)
        record_audit(
            session,
            event_type="message_queued",
            outcome="success",
            actor_device_id=device.id,
            resource_id=payload.client_message_id,
        )
        try:
            session.commit()
        except IntegrityError as exc:
            session.rollback()
            raise HTTPException(
                status_code=409,
                detail="duplicate or conflicting ratchet message number",
            ) from exc
        session.refresh(row)
        await app.state.connections.notify(
            recipient.id,
            {"type": "message_available", "message_id": row.id},
        )
        return MessageAcceptedResponse(message_id=row.id, duplicate=False)

    @app.get("/v1/messages/inbox", response_model=InboxResponse)
    def inbox(
        request: Request,
        device: AuthenticatedDevice,
        cursor: InboxCursor = 0,
        limit_count: InboxLimit = 50,
    ) -> InboxResponse:
        limit(request, f"inbox:{device.id}")
        session: Session = request.state.db
        effective_limit = min(limit_count, chosen.inbox_page_size)
        rows = list(
            session.scalars(
                select(EncryptedMessage)
                .where(
                    EncryptedMessage.recipient_device_id == device.id,
                    EncryptedMessage.acknowledged_at.is_(None),
                    EncryptedMessage.purged_at.is_(None),
                    EncryptedMessage.id > cursor,
                )
                .order_by(EncryptedMessage.id)
                .limit(effective_limit)
            )
        )
        messages = [StoredEnvelopeResponse(**envelope_payload_from_row(row)) for row in rows]
        next_cursor = rows[-1].id if rows else cursor
        return InboxResponse(messages=messages, next_cursor=next_cursor)

    @app.post("/v1/messages/{message_id}/ack", response_model=AckResponse)
    def acknowledge(
        message_id: int,
        request: Request,
        device: AuthenticatedDevice,
        body: Annotated[AckRequest | None, Body()] = None,
    ) -> AckResponse:
        limit(request, f"ack:{device.id}")
        session: Session = request.state.db
        row = session.get(EncryptedMessage, message_id)
        if row is None:
            raise HTTPException(status_code=404, detail="message not found")
        if row.recipient_device_id != device.id:
            record_audit(
                session,
                event_type="message_ack",
                outcome="denied_bola",
                actor_device_id=device.id,
                resource_id=str(message_id),
            )
            session.commit()
            raise HTTPException(status_code=403, detail="message is not addressed to this device")
        if row.acknowledged_at is None:
            ack = body or AckRequest()
            now = utc_now()
            row.acknowledged_at = now
            # The recipient has the message (or has rejected it): drop the content.
            purge_content(row, disposition=ack.disposition, now=now)
            record_audit(
                session,
                event_type="message_ack",
                outcome=(
                    "delivered" if ack.disposition == "delivered" else f"rejected:{ack.reason}"
                ),
                actor_device_id=device.id,
                resource_id=str(message_id),
            )
            session.commit()
        return AckResponse(message_id=message_id, acknowledged=True)

    @app.post("/v1/ws-ticket", response_model=WebSocketTicketResponse)
    def websocket_ticket(
        request: Request,
        device: AuthenticatedDevice,
    ) -> WebSocketTicketResponse:
        limit(request, f"ws-ticket:{device.id}")
        ticket = app.state.tickets.issue(device.id)
        return WebSocketTicketResponse(
            ticket=ticket,
            expires_in_seconds=chosen.websocket_ticket_ttl_seconds,
        )

    @app.websocket("/v1/ws")
    async def websocket_endpoint(websocket: WebSocket) -> None:
        client_ip = websocket.client.host if websocket.client else "unknown"
        origin = websocket.headers.get("origin")
        if chosen.allowed_origins and origin not in chosen.allowed_origins:
            await _refuse(websocket, client_ip, "origin_denied", "origin not allowed")
            return
        if "ticket" in websocket.query_params:
            # Tickets in URLs end up in proxy logs, access logs and browser history.
            await _refuse(
                websocket, client_ip, "ticket_in_url", "send the ticket in the first frame"
            )
            return
        try:
            app.state.limiter.check(f"{client_ip}:ws-connect")
        except HTTPException:
            await _refuse(websocket, client_ip, "rate_limited", "rate limit exceeded")
            return
        await websocket.accept()
        device_id = await _authenticate_first_frame(websocket, client_ip)
        if device_id is None:
            return
        if not await app.state.connections.register(device_id, websocket):
            await _refuse(websocket, client_ip, "too_many_sockets", "too many connections")
            return
        LOGGER.info(
            "websocket connected",
            extra={
                "event": "websocket_auth",
                "outcome": "success",
                "device_id": device_id,
                "client_ip": client_ip,
            },
        )
        try:
            await websocket.send_json({"type": "ready", "device_id": device_id})
            while True:
                message = await websocket.receive_json()
                if message == {"type": "ping"}:
                    await websocket.send_json({"type": "pong"})
                else:
                    await websocket.close(code=1008, reason="unsupported action")
                    return
        except WebSocketDisconnect:
            return
        finally:
            await app.state.connections.disconnect(device_id, websocket)

    async def _refuse(websocket: WebSocket, client_ip: str, outcome: str, reason: str) -> None:
        LOGGER.info(
            "websocket refused",
            extra={"event": "websocket_auth", "outcome": outcome, "client_ip": client_ip},
        )
        await websocket.close(code=1008, reason=reason)

    async def _authenticate_first_frame(websocket: WebSocket, client_ip: str) -> str | None:
        """Read {"type": "auth", "ticket": ...} within the timeout; close on anything else."""
        try:
            frame = await asyncio.wait_for(
                websocket.receive_json(), timeout=chosen.websocket_auth_timeout_seconds
            )
        except WebSocketDisconnect:
            return None
        except (TimeoutError, ValueError, KeyError, TypeError):
            await _refuse(websocket, client_ip, "auth_missing", "authentication required")
            return None
        ticket = frame.get("ticket") if isinstance(frame, dict) else None
        if (
            not isinstance(frame, dict)
            or frame.get("type") != "auth"
            or not isinstance(ticket, str)
            or not 0 < len(ticket) <= MAX_TICKET_LENGTH
        ):
            await _refuse(websocket, client_ip, "auth_malformed", "invalid authentication frame")
            return None
        device_id: str | None = app.state.tickets.consume(ticket)
        if device_id is None:
            await _refuse(websocket, client_ip, "ticket_invalid", "invalid or expired ticket")
        return device_id

    return app


def uvicorn_options(settings: Settings) -> dict[str, Any]:
    """How ``secure-chat-api`` runs uvicorn; kept separate so tests can check it."""
    return {
        "host": settings.host,
        "port": settings.port,
        # The client IP used for rate limiting comes from X-Forwarded-For only when
        # the connection comes from a trusted proxy.
        "proxy_headers": True,
        "forwarded_allow_ips": settings.forwarded_allow_ips or "127.0.0.1",
        "server_header": False,
        "access_log": False,
        "log_config": logging_config(log_format=settings.log_format, level=settings.log_level),
        "ws_max_size": WEBSOCKET_MAX_FRAME_BYTES,
        "timeout_graceful_shutdown": 10,
    }


def main() -> None:
    settings = Settings.from_env()
    logging.config.dictConfig(
        logging_config(log_format=settings.log_format, level=settings.log_level)
    )
    try:
        settings.require_safe_for_environment()
    except InsecureConfiguration as exc:
        LOGGER.critical(str(exc), extra={"event": "startup", "outcome": "insecure_configuration"})
        raise SystemExit(2) from exc
    # One process: the rate limiter, tickets and socket registry live in memory.
    uvicorn.run(create_app(settings), **uvicorn_options(settings))
