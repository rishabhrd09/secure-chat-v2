"""WebSocket notifications: a short-lived ticket over REST, then one socket per client.

The socket only carries "message available" hints; messages themselves are
always fetched from the inbox over REST.
"""

from __future__ import annotations

import asyncio
import logging

from fastapi import APIRouter, Request, WebSocket, WebSocketDisconnect
from sqlalchemy.orm import Session, sessionmaker
from starlette.concurrency import run_in_threadpool

from ..dependencies import (
    CurrentDevice,
    check_rate,
    client_ip,
    connections_of,
    sessions_of,
    settings_of,
    tickets_of,
)
from ..models import Device
from ..rate_limit import RateLimited
from ..schemas import WebSocketTicketResponse

LOGGER = logging.getLogger("secure_chat_foundation.api")
MAX_TICKET_LENGTH = 128
# Auth and ping frames are tiny; refuse anything larger before it is buffered.
WEBSOCKET_MAX_FRAME_BYTES = 64 * 1024

router = APIRouter(tags=["notifications"])


@router.post("/v1/ws-ticket", response_model=WebSocketTicketResponse)
def websocket_ticket(request: Request, device: CurrentDevice) -> WebSocketTicketResponse:
    check_rate(request, f"ws-ticket:{device.id}")
    return WebSocketTicketResponse(
        ticket=tickets_of(request).issue(device.id),
        expires_in_seconds=settings_of(request).websocket_ticket_ttl_seconds,
    )


@router.websocket("/v1/ws")
async def websocket_endpoint(websocket: WebSocket) -> None:
    refusal = _handshake_refusal(websocket)
    if refusal is not None:
        await _refuse(websocket, *refusal)
        return
    await websocket.accept()
    device_id = await _authenticate_first_frame(websocket)
    if device_id is None:
        return
    connections = connections_of(websocket)
    if not await connections.register(device_id, websocket):
        await _refuse(websocket, "too_many_sockets", "too many connections")
        return
    LOGGER.info(
        "websocket connected",
        extra={
            "event": "websocket_auth",
            "outcome": "success",
            "device_id": device_id,
            "client_ip": client_ip(websocket),
        },
    )
    try:
        await websocket.send_json({"type": "ready", "device_id": device_id})
        while True:
            try:
                message = await websocket.receive_json()
                check_rate(websocket, f"ws-frame:{device_id}")
            except RateLimited:
                await _refuse(
                    websocket, "rate_limited", "rate limit exceeded", event="websocket_frame"
                )
                return
            except (ValueError, KeyError, TypeError):
                # Not JSON, or a binary frame: the protocol uses neither.
                await _refuse(
                    websocket, "frame_malformed", "invalid frame", event="websocket_frame"
                )
                return
            if message == {"type": "ping"}:
                await websocket.send_json({"type": "pong"})
            else:
                await websocket.close(code=1008, reason="unsupported action")
                return
    except WebSocketDisconnect:
        return
    finally:
        await connections.disconnect(device_id, websocket)


def _handshake_refusal(websocket: WebSocket) -> tuple[str, str] | None:
    """Why this socket is not even opened, for the log and for the client; None if it may be."""
    ticket = websocket.query_params.get("ticket")
    if ticket is not None:
        # URLs end up in proxy logs and browser history, so this ticket is spent as well.
        tickets_of(websocket).consume(ticket)
        return "ticket_in_url", "send the ticket in the first frame"
    allowed_origins = settings_of(websocket).allowed_origins
    if allowed_origins and websocket.headers.get("origin") not in allowed_origins:
        return "origin_denied", "origin not allowed"
    try:
        check_rate(websocket, f"ws-connect:{client_ip(websocket)}")
    except RateLimited:
        return "rate_limited", "rate limit exceeded"
    return None


async def _authenticate_first_frame(websocket: WebSocket) -> str | None:
    """Read {"type": "auth", "ticket": ...} within the timeout; close on anything else."""
    try:
        frame = await asyncio.wait_for(
            websocket.receive_json(),
            timeout=settings_of(websocket).websocket_auth_timeout_seconds,
        )
    except WebSocketDisconnect:
        return None
    except (TimeoutError, ValueError, KeyError, TypeError):
        await _refuse(websocket, "auth_missing", "authentication required")
        return None
    ticket = frame.get("ticket") if isinstance(frame, dict) else None
    if (
        not isinstance(frame, dict)
        or frame.get("type") != "auth"
        or not isinstance(ticket, str)
        or not 0 < len(ticket) <= MAX_TICKET_LENGTH
    ):
        await _refuse(websocket, "auth_malformed", "invalid authentication frame")
        return None
    device_id = tickets_of(websocket).consume(ticket)
    # A ticket issued before revocation must not outlive it; the operator CLI revokes
    # from another process, so the database has the final word.
    if device_id is None or not await run_in_threadpool(
        _device_is_active, sessions_of(websocket), device_id
    ):
        await _refuse(websocket, "ticket_invalid", "invalid or expired ticket")
        return None
    return device_id


def _device_is_active(sessions: sessionmaker[Session], device_id: str) -> bool:
    with sessions() as session:
        device = session.get(Device, device_id)
        return device is not None and not device.revoked


async def _refuse(
    websocket: WebSocket, outcome: str, reason: str, *, event: str = "websocket_auth"
) -> None:
    LOGGER.info(
        "websocket refused",
        extra={"event": event, "outcome": outcome, "client_ip": client_ip(websocket)},
    )
    await websocket.close(code=1008, reason=reason)
