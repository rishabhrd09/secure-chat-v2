"""Small synchronous client for the FastAPI relay."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

import httpx

from secure_chat_foundation.crypto.identity import PublicBundle
from secure_chat_foundation.crypto.session import EncryptedEnvelope
from secure_chat_foundation.dispositions import Disposition, RejectReason

REQUEST_TIMEOUT_SECONDS = 10
# A header name, not a secret.
INVITE_TOKEN_HEADER = "X-Invite-Token"  # noqa: S105  # nosec B105
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class DeviceRevoked(RuntimeError):
    """The relay reports (HTTP 410) that a device has been revoked."""


class InviteRequired(RuntimeError):
    """The relay is invite-only and refused the registration (HTTP 403)."""


# Answers that will not change if the same request is sent again.
PERMANENT_REFUSALS = frozenset({400, 404, 409, 413, 422})


class RelayRefused(RuntimeError):
    """The relay refused a request for good (malformed, too large, conflicting).

    Retrying cannot help, unlike a network error, a 5xx or a 429.
    """

    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(f"relay refused the request ({status_code}): {detail}")
        self.status_code = status_code


def require_secure_transport(server_url: str) -> None:
    """Bearer tokens only travel over HTTPS; plain HTTP is allowed for localhost only."""
    parts = urlsplit(server_url)
    if parts.scheme == "https":
        return
    if parts.scheme == "http" and parts.hostname in _LOOPBACK_HOSTS:
        return
    raise ValueError(
        f"refusing to send credentials to {server_url!r}: use https:// "
        "(plain http:// is allowed only for localhost)"
    )


class RelayClient:
    """Thin wrapper over the relay's REST API.

    ``http`` lets callers supply the transport.  Production code uses a plain
    ``httpx.Client`` whose timeout applies to every request; tests pass FastAPI's
    ``TestClient`` so the real CLI logic runs against the real application
    in-process.  The HTTPS check applies to the real network transport only.
    To trust a private CA (a test deployment), set ``SSL_CERT_FILE``.
    """

    def __init__(
        self,
        server_url: str,
        bearer_token: str | None = None,
        *,
        http: httpx.Client | None = None,
    ) -> None:
        if http is None:
            require_secure_transport(server_url)
        self.server_url = server_url.rstrip("/")
        self.bearer_token = bearer_token
        self._http = http if http is not None else httpx.Client(timeout=REQUEST_TIMEOUT_SECONDS)

    def _headers(self) -> dict[str, str]:
        if not self.bearer_token:
            return {}
        return {"Authorization": f"Bearer {self.bearer_token}"}

    def register(self, bundle: PublicBundle, *, invite_token: str | None = None) -> str:
        headers = {INVITE_TOKEN_HEADER: invite_token} if invite_token else {}
        response = self._http.post(
            f"{self.server_url}/v1/devices/register",
            headers=headers,
            json=bundle.as_dict(),
        )
        if response.status_code == 403:
            raise InviteRequired(f"registration refused: {_detail(response)}")
        _raise(response)
        return str(response.json()["bearer_token"])

    def get_bundle(self, device_id: str) -> PublicBundle:
        response = self._http.get(
            f"{self.server_url}/v1/devices/{device_id}/bundle",
            headers=self._headers(),
        )
        _raise(response)
        return PublicBundle.from_dict(dict(response.json()))

    def revoke_self(self, reason: str) -> dict[str, Any]:
        response = self._http.post(
            f"{self.server_url}/v1/devices/me/revoke",
            headers=self._headers(),
            json={"reason": reason},
        )
        _raise(response)
        return dict(response.json())

    def send(self, envelope: EncryptedEnvelope) -> dict[str, Any]:
        response = self._http.post(
            f"{self.server_url}/v1/messages",
            headers=self._headers(),
            json=envelope.as_dict(),
        )
        _raise(response)
        return dict(response.json())

    def inbox(self, *, cursor: int = 0, limit: int = 100) -> dict[str, Any]:
        response = self._http.get(
            f"{self.server_url}/v1/messages/inbox",
            headers=self._headers(),
            params={"cursor": cursor, "limit": limit},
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
        )
        _raise(response)


def _raise(response: httpx.Response) -> None:
    if response.status_code == 410:
        raise DeviceRevoked(f"relay reports the device has been revoked: {_detail(response)}")
    if response.status_code in PERMANENT_REFUSALS:
        raise RelayRefused(response.status_code, _detail(response))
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
