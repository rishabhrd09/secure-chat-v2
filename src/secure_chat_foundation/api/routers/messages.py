"""Sending envelopes, fetching the inbox, and acknowledging delivery."""

from __future__ import annotations

import logging
from typing import Annotated

from fastapi import APIRouter, Body, HTTPException, Path, Query, Request
from starlette.concurrency import run_in_threadpool

from ..audit import record_audit
from ..delivery import accept_message
from ..dependencies import CurrentDevice, Db, check_rate, connections_of, settings_of
from ..inbox import inbox_page
from ..models import EncryptedMessage, utc_now
from ..retention import without_content
from ..schemas import (
    AckRequest,
    AckResponse,
    InboxResponse,
    MessageAcceptedResponse,
    MessageCreateRequest,
    StoredEnvelopeResponse,
)

LOGGER = logging.getLogger("secure_chat_foundation.api")
# IDs fit in a signed 64-bit integer; anything larger is a validation error, not a crash.
MAX_ID = 2**63 - 1
InboxCursor = Annotated[int, Query(ge=0, le=MAX_ID)]
InboxLimit = Annotated[int, Query(ge=1, le=100)]
MessageId = Annotated[int, Path(ge=1, le=MAX_ID)]

router = APIRouter(tags=["messages"])


@router.post("/v1/messages", response_model=MessageAcceptedResponse, status_code=202)
async def post_message(
    payload: MessageCreateRequest,
    request: Request,
    session: Db,
    device: CurrentDevice,
) -> MessageAcceptedResponse:
    check_rate(request, f"message:{device.id}")
    accepted = await run_in_threadpool(
        accept_message,
        session,
        payload,
        device,
        max_ciphertext_bytes=settings_of(request).max_ciphertext_bytes,
        max_undelivered=settings_of(request).max_undelivered_per_sender,
    )
    if not accepted.duplicate:
        await connections_of(request).notify(
            accepted.recipient_device_id,
            {"type": "message_available", "message_id": accepted.message_id},
        )
    return MessageAcceptedResponse(message_id=accepted.message_id, duplicate=accepted.duplicate)


@router.get("/v1/messages/inbox", response_model=InboxResponse)
def inbox(
    request: Request,
    session: Db,
    device: CurrentDevice,
    cursor: InboxCursor = 0,
    limit: InboxLimit = 50,
) -> InboxResponse:
    check_rate(request, f"inbox:{device.id}")
    settings = settings_of(request)
    rows, next_cursor = inbox_page(
        session,
        device.id,
        cursor=cursor,
        limit=min(limit, settings.inbox_page_size),
        max_bytes=settings.inbox_page_bytes,
    )
    messages = []
    for row in rows:
        try:
            messages.append(StoredEnvelopeResponse.from_row(row))
        except ValueError as exc:
            # Only a damaged database gets here. One bad row must not block the inbox, and
            # the log names the row, not what is in it.
            LOGGER.error(
                "skipped a damaged message",
                extra={
                    "event": "message_damaged",
                    "outcome": type(exc).__name__,
                    "resource_id": str(row.id),
                },
            )
    return InboxResponse(messages=messages, next_cursor=next_cursor)


@router.post("/v1/messages/{message_id}/ack", response_model=AckResponse)
def acknowledge(
    message_id: MessageId,
    request: Request,
    session: Db,
    device: CurrentDevice,
    body: Annotated[AckRequest | None, Body()] = None,
) -> AckResponse:
    check_rate(request, f"ack:{device.id}")
    row = session.get(EncryptedMessage, message_id)
    if row is None or row.recipient_device_id != device.id:
        # The same answer for "not yours" and "does not exist", so a caller cannot
        # probe which message IDs are in use. The attempt is still audited.
        if row is not None:
            record_audit(
                session,
                event_type="message_ack",
                outcome="denied_bola",
                actor_device_id=device.id,
                resource_id=str(message_id),
            )
            session.commit()
        raise HTTPException(status_code=404, detail="message not found")
    if row.acknowledged_at is None:
        ack = body or AckRequest()
        now = utc_now()
        row.acknowledged_at = now
        # The recipient has the message (or has rejected it): drop the content.
        for column, value in without_content(disposition=ack.disposition, now=now).items():
            setattr(row, column, value)
        record_audit(
            session,
            event_type="message_ack",
            outcome="delivered" if ack.disposition == "delivered" else f"rejected:{ack.reason}",
            actor_device_id=device.id,
            resource_id=str(message_id),
        )
        session.commit()
    return AckResponse(message_id=message_id, acknowledged=True)
