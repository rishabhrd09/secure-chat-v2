"""Small synchronous client for the FastAPI relay."""

from __future__ import annotations

import re
import sys
import time
from typing import Any
from urllib.parse import urlsplit

import httpx

from secure_chat_foundation.crypto.identity import PublicBundle
from secure_chat_foundation.crypto.session import EncryptedEnvelope
from secure_chat_foundation.dispositions import Disposition, RejectReason
from secure_chat_foundation.wire import INVITE_TOKEN_HEADER, LOOPBACK_HOSTS

from .terminal import printable

REQUEST_TIMEOUT_SECONDS = 10
# How often to wait when the relay limits the rate, and the longest wait to accept from it.
MAX_PAUSES = 3
MAX_PAUSE_SECONDS = 120
# An error text from the relay is shown to the user; more than this is not an explanation.
MAX_DETAIL_CHARS = 300


class DeviceRevoked(RuntimeError):
    """The relay reports (HTTP 410) that a device has been revoked."""


class InviteRequired(RuntimeError):
    """The relay is invite-only and refused the registration (HTTP 403)."""


class RelayUnavailable(RuntimeError):
    """No connection, or the relay cannot take the request now. Trying later can help."""


# Answers that will not change if the same request is sent again.
PERMANENT_REFUSALS = frozenset({400, 404, 409, 413, 422})


class RelayRefused(RuntimeError):
    """The relay refused a request for good (malformed, too large, conflicting).

    Trying again cannot help, unlike with RelayUnavailable.
    """

    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(f"relay refused the request ({status_code}): {detail}")
        self.status_code = status_code


def require_secure_transport(server_url: str) -> None:
    """Bearer tokens only travel over HTTPS; plain HTTP is allowed for localhost only."""
    parts = urlsplit(server_url)
    if parts.scheme == "https":
        return
    if parts.scheme == "http" and parts.hostname in LOOPBACK_HOSTS:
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

    def register(self, bundle: PublicBundle, *, invite_token: str | None = None) -> str:
        headers = {INVITE_TOKEN_HEADER: invite_token} if invite_token else {}
        response = self._send(
            "POST", "/v1/devices/register", headers=headers, json=bundle.as_dict()
        )
        if response.status_code == 403:
            raise InviteRequired(f"registration refused: {_detail(response)}")
        return str(_answer(response)["bearer_token"])

    def get_bundle(self, device_id: str) -> PublicBundle:
        return PublicBundle.from_dict(_answer(self._send("GET", f"/v1/devices/{device_id}/bundle")))

    def revoke_self(self, reason: str) -> dict[str, Any]:
        return _answer(self._send("POST", "/v1/devices/me/revoke", json={"reason": reason}))

    def send(self, envelope: EncryptedEnvelope) -> dict[str, Any]:
        return _answer(self._send("POST", "/v1/messages", json=envelope.as_dict()))

    def inbox(self, *, cursor: int = 0, limit: int = 100) -> dict[str, Any]:
        return _answer(
            self._send("GET", "/v1/messages/inbox", params={"cursor": cursor, "limit": limit})
        )

    def websocket_ticket(self) -> str:
        return str(_answer(self._send("POST", "/v1/ws-ticket"))["ticket"])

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
        _answer(self._send("POST", f"/v1/messages/{server_message_id}/ack", json=body))

    def _send(
        self, method: str, path: str, *, headers: dict[str, str] | None = None, **content: Any
    ) -> httpx.Response:
        """One request. When the relay limits the rate, wait as long as it asks, then repeat."""
        if self.bearer_token:
            headers = {"Authorization": f"Bearer {self.bearer_token}"}
        for _pause in range(MAX_PAUSES):
            response = self._send_once(method, path, headers=headers, **content)
            seconds = _requested_pause(response)
            if seconds is None:
                return response
            print(f"the relay limits the rate; going on in {seconds} s", file=sys.stderr)
            time.sleep(seconds)
        return self._send_once(method, path, headers=headers, **content)

    def _send_once(self, method: str, path: str, **content: Any) -> httpx.Response:
        try:
            return self._http.request(method, f"{self.server_url}{path}", **content)
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            raise RelayUnavailable(
                f"cannot reach the relay at {self.server_url}: {str(exc) or type(exc).__name__}"
            ) from exc


def _requested_pause(response: httpx.Response) -> int | None:
    """The seconds a 429 asks us to wait, or None when there is no reason to wait."""
    asked = response.headers.get("Retry-After", "")
    if response.status_code != 429 or not re.fullmatch("[0-9]{1,3}", asked):
        return None
    return int(asked) if int(asked) <= MAX_PAUSE_SECONDS else None


def _answer(response: httpx.Response) -> dict[str, Any]:
    """The JSON object of a successful answer; anything else is an error worth explaining."""
    status, detail = response.status_code, _detail(response)
    if status == 401:
        raise RuntimeError(
            "the relay no longer accepts this device (401): it was revoked, or the relay "
            "was set up again"
        )
    if status == 410:
        raise DeviceRevoked(f"relay reports the device has been revoked: {detail}")
    if status in PERMANENT_REFUSALS:
        raise RelayRefused(status, detail)
    if status == 429 or status >= 500:
        raise RelayUnavailable(f"the relay cannot take this now ({status}): {detail}")
    try:
        body = response.json()
    except ValueError:
        body = None
    if not response.is_success or not isinstance(body, dict):
        raise RuntimeError(
            "this does not look like a secure-chat relay; check its address. "
            f"It answered ({status}): {detail}"
        )
    return body


def _detail(response: httpx.Response) -> str:
    """The relay's own explanation, safe to print."""
    try:
        detail = str(response.json()["detail"])
    except (ValueError, KeyError, TypeError):
        detail = response.text
    return printable(detail[:MAX_DETAIL_CHARS]) or "no explanation"
