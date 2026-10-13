from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from secure_chat_foundation.api.app import create_app
from secure_chat_foundation.config import Settings
from secure_chat_foundation.crypto.identity import IdentityKeyPair
from secure_chat_foundation.crypto.session import SessionState


@pytest.fixture
def client(tmp_path: Path):
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'test.db'}",
        allowed_origins=("https://chat.test",),
        rate_limit_requests=1000,
        rate_limit_window_seconds=60,
    )
    with TestClient(create_app(settings)) as test_client:
        yield test_client


def register(client: TestClient, identity: IdentityKeyPair) -> str:
    response = client.post("/v1/devices/register", json=identity.public_bundle().as_dict())
    assert response.status_code == 201, response.text
    return str(response.json()["bearer_token"])


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def setup_message(client: TestClient):
    alice = IdentityKeyPair.generate("alice-device")
    bob = IdentityKeyPair.generate("bob-device")
    charlie = IdentityKeyPair.generate("charlie-device")
    alice_token = register(client, alice)
    bob_token = register(client, bob)
    charlie_token = register(client, charlie)
    session = SessionState.initiate(alice, bob.public_bundle())
    envelope = session.encrypt(b"server must not see this plaintext")
    return alice, bob, charlie, alice_token, bob_token, charlie_token, envelope


def test_registration_and_public_bundle_lookup(client: TestClient):
    alice = IdentityKeyPair.generate("alice-device")
    register(client, alice)
    response = client.get("/v1/devices/alice-device/bundle")
    assert response.status_code == 200
    assert response.json() == alice.public_bundle().as_dict()
    duplicate = client.post(
        "/v1/devices/register",
        json=alice.public_bundle().as_dict(),
    )
    assert duplicate.status_code == 409


def test_message_delivery_idempotency_and_bola_protection(client: TestClient):
    (
        _alice,
        _bob,
        _charlie,
        alice_token,
        bob_token,
        charlie_token,
        envelope,
    ) = setup_message(client)

    sent = client.post("/v1/messages", headers=auth(alice_token), json=envelope.as_dict())
    assert sent.status_code == 202, sent.text
    message_id = sent.json()["message_id"]
    assert sent.json()["duplicate"] is False

    duplicate = client.post("/v1/messages", headers=auth(alice_token), json=envelope.as_dict())
    assert duplicate.status_code == 202
    assert duplicate.json() == {"message_id": message_id, "duplicate": True}

    bob_inbox = client.get("/v1/messages/inbox", headers=auth(bob_token))
    assert bob_inbox.status_code == 200
    assert len(bob_inbox.json()["messages"]) == 1
    stored = bob_inbox.json()["messages"][0]
    assert stored["ciphertext_b64"] == envelope.ciphertext_b64
    assert "server must not see" not in str(stored)

    assert client.get("/v1/messages/inbox", headers=auth(charlie_token)).json()["messages"] == []
    denied = client.post(f"/v1/messages/{message_id}/ack", headers=auth(charlie_token))
    assert denied.status_code == 403

    acknowledged = client.post(f"/v1/messages/{message_id}/ack", headers=auth(bob_token))
    assert acknowledged.status_code == 200
    assert client.get("/v1/messages/inbox", headers=auth(bob_token)).json()["messages"] == []


def test_sender_is_bound_to_authenticated_device(client: TestClient):
    (
        _alice,
        _bob,
        _charlie,
        _alice_token,
        _bob_token,
        charlie_token,
        envelope,
    ) = setup_message(client)
    response = client.post("/v1/messages", headers=auth(charlie_token), json=envelope.as_dict())
    assert response.status_code == 403


def test_conflicting_message_number_is_rejected(client: TestClient):
    alice = IdentityKeyPair.generate("alice-device")
    bob = IdentityKeyPair.generate("bob-device")
    token = register(client, alice)
    register(client, bob)
    session = SessionState.initiate(alice, bob.public_bundle())
    first = session.encrypt(b"one")
    assert client.post("/v1/messages", headers=auth(token), json=first.as_dict()).status_code == 202

    conflict = first.as_dict()
    conflict["client_message_id"] = "00000000-0000-4000-8000-000000000001"
    response = client.post("/v1/messages", headers=auth(token), json=conflict)
    assert response.status_code == 409


def test_websocket_origin_and_single_use_ticket(client: TestClient):
    alice = IdentityKeyPair.generate("alice-device")
    token = register(client, alice)

    ticket_response = client.post("/v1/ws-ticket", headers=auth(token))
    ticket = ticket_response.json()["ticket"]
    with client.websocket_connect(
        f"/v1/ws?ticket={ticket}", headers={"origin": "https://chat.test"}
    ) as websocket:
        assert websocket.receive_json() == {"type": "ready", "device_id": "alice-device"}
        websocket.send_json({"type": "ping"})
        assert websocket.receive_json() == {"type": "pong"}

    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(
            f"/v1/ws?ticket={ticket}", headers={"origin": "https://chat.test"}
        ):
            pass

    fresh = client.post("/v1/ws-ticket", headers=auth(token)).json()["ticket"]
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(
            f"/v1/ws?ticket={fresh}", headers={"origin": "https://evil.test"}
        ):
            pass
