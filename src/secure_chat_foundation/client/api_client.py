"""Small synchronous client for the FastAPI relay."""

from __future__ import annotations

from typing import Any

import httpx

from secure_chat_foundation.crypto.identity import PublicBundle
from secure_chat_foundation.crypto.session import EncryptedEnvelope
from secure_chat_foundation.dispositions import Disposition, RejectReason

REQUEST_TIMEOUT_SECONDS = 10


class DeviceRevoked(RuntimeError):
    """The relay reports (HTTP 410) that a device has been revoked."""


class RelayClient:
    """Thin wrapper over the relay's REST API.

    ``http`` lets callers supply the transport.  Production code uses a plain
    ``httpx.Client``; tests pass FastAPI's ``TestClient`` so the real CLI logic
    runs against the real application in-process.
    """

    def __init__(
        self,
        server_url: str,
        bearer_token: str | None = None,
        *,
        http: httpx.Client | None = None,
    ) -> None:
        self.server_url = server_url.rstrip("/")
        self.bearer_token = bearer_token
        self._http = http if http is not None else httpx.Client(timeout=REQUEST_TIMEOUT_SECONDS)

    def _headers(self) -> dict[str, str]:
        if not self.bearer_token:
            return {}
        return {"Authorization": f"Bearer {self.bearer_token}"}

    def register(self, bundle: PublicBundle) -> str:
        response = self._http.post(
            f"{self.server_url}/v1/devices/register",
            json=bundle.as_dict(),
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        _raise(response)
        return str(response.json()["bearer_token"])

    def get_bundle(self, device_id: str) -> PublicBundle:
        response = self._http.get(
            f"{self.server_url}/v1/devices/{device_id}/bundle",
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        _raise(response)
        return PublicBundle.from_dict(dict(response.json()))

    def revoke_self(self, reason: str) -> dict[str, Any]:
        response = self._http.post(
            f"{self.server_url}/v1/devices/me/revoke",
            headers=self._headers(),
            json={"reason": reason},
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        _raise(response)
        return dict(response.json())

    def send(self, envelope: EncryptedEnvelope) -> dict[str, Any]:
        response = self._http.post(
            f"{self.server_url}/v1/messages",
            headers=self._headers(),
            json=envelope.as_dict(),
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        _raise(response)
        return dict(response.json())

    def inbox(self, *, cursor: int = 0, limit: int = 100) -> dict[str, Any]:
        response = self._http.get(
            f"{self.server_url}/v1/messages/inbox",
            headers=self._headers(),
            params={"cursor": cursor, "limit": limit},
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        _raise(response)
        return dict(response.json())

    def ack(
        self,
        server_message_id: int,
        *,
        disposition: Disposition = "delivered",
        reason: RejectReason | None = None,
    ) -> None:
        body: dict[str, str] = {"disposition": disposition}
        if reason is not None:
            body["reason"] = reason
        response = self._http.post(
            f"{self.server_url}/v1/messages/{server_message_id}/ack",
            headers=self._headers(),
            json=body,
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        _raise(response)


def _raise(response: httpx.Response) -> None:
    if response.status_code == 410:
        raise DeviceRevoked(f"relay reports the device has been revoked: {_detail(response)}")
    try:
        response.raise_for_status()
    except httpx.HTTPStatusError as exc:
        raise RuntimeError(
            f"relay request failed ({response.status_code}): {_detail(response)}"
        ) from exc


def _detail(response: httpx.Response) -> str:
    try:
        return str(response.json().get("detail", response.text))
    except ValueError:
        return response.text
