"""Small synchronous client for the FastAPI relay."""

from __future__ import annotations

from typing import Any

import httpx

from secure_chat_foundation.crypto.identity import PublicBundle
from secure_chat_foundation.crypto.session import EncryptedEnvelope


class RelayClient:
    def __init__(self, server_url: str, bearer_token: str | None = None) -> None:
        self.server_url = server_url.rstrip("/")
        self.bearer_token = bearer_token

    def _headers(self) -> dict[str, str]:
        if not self.bearer_token:
            return {}
        return {"Authorization": f"Bearer {self.bearer_token}"}

    def register(self, bundle: PublicBundle) -> str:
        response = httpx.post(
            f"{self.server_url}/v1/devices/register",
            json=bundle.as_dict(),
            timeout=10,
        )
        _raise(response)
        return str(response.json()["bearer_token"])

    def get_bundle(self, device_id: str) -> PublicBundle:
        response = httpx.get(
            f"{self.server_url}/v1/devices/{device_id}/bundle",
            timeout=10,
        )
        _raise(response)
        return PublicBundle.from_dict(dict(response.json()))

    def send(self, envelope: EncryptedEnvelope) -> dict[str, Any]:
        response = httpx.post(
            f"{self.server_url}/v1/messages",
            headers=self._headers(),
            json=envelope.as_dict(),
            timeout=10,
        )
        _raise(response)
        return dict(response.json())

    def inbox(self, *, cursor: int = 0, limit: int = 100) -> dict[str, Any]:
        response = httpx.get(
            f"{self.server_url}/v1/messages/inbox",
            headers=self._headers(),
            params={"cursor": cursor, "limit": limit},
            timeout=10,
        )
        _raise(response)
        return dict(response.json())

    def ack(self, server_message_id: int) -> None:
        response = httpx.post(
            f"{self.server_url}/v1/messages/{server_message_id}/ack",
            headers=self._headers(),
            timeout=10,
        )
        _raise(response)


def _raise(response: httpx.Response) -> None:
    try:
        response.raise_for_status()
    except httpx.HTTPStatusError as exc:
        detail = response.text
        try:
            detail = str(response.json().get("detail", detail))
        except ValueError:
            detail = response.text
        raise RuntimeError(
            f"relay request failed ({response.status_code}): {detail}"
        ) from exc
