"""FastAPI ciphertext relay for the Secure Chat Foundation portfolio project."""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated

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
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.middleware.base import RequestResponseEndpoint
from starlette.responses import Response

from secure_chat_foundation import __version__
from secure_chat_foundation.config import Settings
from secure_chat_foundation.crypto.encoding import b64decode
from secure_chat_foundation.crypto.identity import PublicBundle
from secure_chat_foundation.crypto.session import SessionError

from .auth import authenticated_device, issue_device_token
from .db import create_database_engine, create_session_factory, initialise_database
from .models import AuditEvent, Device, EncryptedMessage, utc_now
from .rate_limit import FixedWindowLimiter
from .retention import purge_content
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

AuthenticatedDevice = Annotated[Device, Depends(authenticated_device)]
InboxCursor = Annotated[int, Query(ge=0)]
InboxLimit = Annotated[int, Query(alias="limit", ge=1, le=100)]
MAX_TICKET_LENGTH = 128


def create_app(settings: Settings | None = None) -> FastAPI:
    chosen = settings or Settings.from_env()
    engine = create_database_engine(chosen.database_url)
    session_factory = create_session_factory(engine)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        initialise_database(engine)
        yield
        engine.dispose()

    app = FastAPI(
        title="Secure Chat Foundation Ciphertext Relay",
        version=__version__,
        description=(
            "A server-blind educational relay: public device bundles, opaque encrypted "
            "envelopes, BOLA-safe inbox access, idempotency, and WebSocket notifications."
        ),
        lifespan=lifespan,
    )
    app.state.settings = chosen
    app.state.session_factory = session_factory
    app.state.tickets = TicketStore(chosen.websocket_ticket_ttl_seconds)
    app.state.connections = ConnectionManager()
    app.state.limiter = FixedWindowLimiter(
        requests=chosen.rate_limit_requests,
        window_seconds=chosen.rate_limit_window_seconds,
    )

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

    @app.exception_handler(SessionError)
    async def session_error_handler(_request: Request, exc: SessionError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"detail": str(exc)})

    def audit(
        session: Session,
        *,
        event_type: str,
        outcome: str,
        actor_device_id: str | None = None,
        resource_id: str | None = None,
    ) -> None:
        session.add(
            AuditEvent(
                actor_device_id=actor_device_id,
                event_type=event_type,
                outcome=outcome,
                resource_id=resource_id,
            )
        )

    def limit(request: Request, key: str) -> None:
        client_ip = request.client.host if request.client else "unknown"
        app.state.limiter.check(f"{client_ip}:{key}")

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post(
        "/v1/devices/register",
        response_model=DeviceRegisterResponse,
        status_code=201,
    )
    def register_device(payload: DeviceRegisterRequest, request: Request) -> DeviceRegisterResponse:
        limit(request, "register")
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
        audit(
            session,
            event_type="device_registered",
            outcome="success",
            actor_device_id=device.id,
            resource_id=device.id,
        )
        session.commit()
        return DeviceRegisterResponse(device_id=device.id, bearer_token=token)

    @app.get(
        "/v1/devices/{device_id}/bundle",
        response_model=PublicBundleResponse,
    )
    def get_bundle(device_id: str, request: Request) -> PublicBundleResponse:
        limit(request, "bundle")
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
            audit(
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
        audit(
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
            audit(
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
            audit(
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
        origin = websocket.headers.get("origin")
        if chosen.allowed_origins and origin not in chosen.allowed_origins:
            await websocket.close(code=1008, reason="origin not allowed")
            return
        if "ticket" in websocket.query_params:
            # Tickets in URLs end up in proxy logs, access logs and browser history.
            await websocket.close(code=1008, reason="send the ticket in the first frame")
            return
        client_ip = websocket.client.host if websocket.client else "unknown"
        try:
            app.state.limiter.check(f"{client_ip}:ws-connect")
        except HTTPException:
            await websocket.close(code=1008, reason="rate limit exceeded")
            return
        await websocket.accept()
        device_id = await _authenticate_first_frame(websocket)
        if device_id is None:
            return
        await app.state.connections.register(device_id, websocket)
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

    async def _authenticate_first_frame(websocket: WebSocket) -> str | None:
        """Read {"type": "auth", "ticket": ...} within the timeout; close on anything else."""
        try:
            frame = await asyncio.wait_for(
                websocket.receive_json(), timeout=chosen.websocket_auth_timeout_seconds
            )
        except WebSocketDisconnect:
            return None
        except (TimeoutError, ValueError, KeyError, TypeError):
            await websocket.close(code=1008, reason="authentication required")
            return None
        ticket = frame.get("ticket") if isinstance(frame, dict) else None
        if (
            not isinstance(frame, dict)
            or frame.get("type") != "auth"
            or not isinstance(ticket, str)
            or not 0 < len(ticket) <= MAX_TICKET_LENGTH
        ):
            await websocket.close(code=1008, reason="invalid authentication frame")
            return None
        device_id: str | None = app.state.tickets.consume(ticket)
        if device_id is None:
            await websocket.close(code=1008, reason="invalid or expired ticket")
        return device_id

    return app


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    uvicorn.run(
        "secure_chat_foundation.api.app:create_app",
        factory=True,
        host="127.0.0.1",
        port=8000,
        reload=False,
    )


app = create_app()
