"""Helpers for tests that call the relay's HTTP API directly."""

from __future__ import annotations

from fastapi.testclient import TestClient

from secure_chat_foundation.crypto.identity import IdentityKeyPair

# The one origin a test relay accepts WebSockets from (conftest's make_settings).
ALLOWED_ORIGIN = "https://chat.test"
ORIGIN = {"origin": ALLOWED_ORIGIN}
# The invite token of the invite_only relay fixture.
INVITE = "invite-" + "a" * 40
# A loopback name, so that the client accepts plain HTTP; the requests stay in-process.
RELAY_URL = "http://localhost"
PASSPHRASE = "correct horse battery staple"


def register(http: TestClient, identity: IdentityKeyPair) -> str:
    """Register a device and return its bearer token."""
    response = http.post("/v1/devices/register", json=identity.public_bundle().as_dict())
    assert response.status_code == 201, response.text
    return str(response.json()["bearer_token"])


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def bundle(device_id: str) -> dict[str, str]:
    """A new device's public bundle, as a registration body."""
    return IdentityKeyPair.generate(device_id).public_bundle().as_dict()
