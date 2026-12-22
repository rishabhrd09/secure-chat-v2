"""Device registration, the members-only key directory, and self-revocation."""

from __future__ import annotations

import hashlib
import hmac
from typing import Annotated

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from secure_chat_foundation.wire import INVITE_TOKEN_HEADER

from ..audit import record_audit
from ..dependencies import (
    CurrentDevice,
    Db,
    check_rate,
    check_registration_rate,
    connections_of,
    settings_of,
    tickets_of,
)
from ..models import Device
from ..registration import register_new_device
from ..retention import purge_revoked
from ..revocation import revoke_device
from ..schemas import (
    DeviceRegisterRequest,
    DeviceRegisterResponse,
    PublicBundleResponse,
    RevokeRequest,
    RevokeResponse,
)

router = APIRouter(tags=["devices"])


def registration_allowed(request: Request, session: Db) -> None:
    """Rate limit, then the invite check, before the body is even read."""
    check_registration_rate(request)
    expected = settings_of(request).invite_token
    if expected is None:
        return
    provided = request.headers.get(INVITE_TOKEN_HEADER, "")
    # Comparing digests keeps the comparison constant-time and length-independent.
    if not hmac.compare_digest(_digest(provided), _digest(expected)):
        record_audit(session, event_type="device_registered", outcome="denied_invite")
        session.commit()
        raise HTTPException(status_code=403, detail="registration requires a valid invite token")


def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode("utf-8")).digest()


@router.post(
    "/v1/devices/register",
    response_model=DeviceRegisterResponse,
    status_code=201,
    dependencies=[Depends(registration_allowed)],
    # The body is parsed by hand, after the gate: FastAPI decodes a declared body
    # before it runs any dependency. This keeps the schema in the OpenAPI document.
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": DeviceRegisterRequest.model_json_schema()}},
        }
    },
)
async def register_device(request: Request, session: Db) -> DeviceRegisterResponse:
    try:
        payload = DeviceRegisterRequest.model_validate_json(await request.body())
    except ValidationError as exc:
        errors = exc.errors(include_url=False)
        raise RequestValidationError(
            [{**error, "loc": ("body", *error["loc"])} for error in errors]
        ) from exc
    token = await run_in_threadpool(
        register_new_device,
        session,
        payload,
        max_active_devices=settings_of(request).max_active_devices,
    )
    return DeviceRegisterResponse(device_id=payload.device_id, bearer_token=token)


@router.get("/v1/devices/{device_id}/bundle", response_model=PublicBundleResponse)
def get_bundle(
    device_id: str, request: Request, session: Db, caller: CurrentDevice
) -> PublicBundleResponse:
    # Only registered devices may look up keys, so outsiders cannot enumerate members.
    check_rate(request, f"bundle:{caller.id}")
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


@router.post("/v1/devices/me/revoke", response_model=RevokeResponse)
async def revoke_me(
    request: Request,
    session: Db,
    device: CurrentDevice,
    body: Annotated[RevokeRequest | None, Body()] = None,
) -> RevokeResponse:
    check_rate(request, f"revoke:{device.id}")
    reason = (body or RevokeRequest()).reason
    await run_in_threadpool(revoke_device, session, device, revoked_by="self", reason=reason)
    tickets_of(request).discard_device(device.id)
    await connections_of(request).close_device(device.id, reason="device revoked")
    purged = await run_in_threadpool(purge_revoked, session, [device.id])
    return RevokeResponse(device_id=device.id, revoked=True, purged_messages=purged)
