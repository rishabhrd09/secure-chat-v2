from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from secure_chat_foundation.api.app import create_app
from secure_chat_foundation.crypto.identity import IdentityKeyPair
from secure_chat_foundation.crypto.session import SessionState


@pytest.fixture
def client(make_settings):
    with TestClient(create_app(make_settings(rate_limit_requests=1000))) as test_client:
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
    token = register(client, alice)
    response = client.get("/v1/devices/alice-device/bundle", headers=auth(token))
    assert response.status_code == 200
    assert response.json() == alice.public_bundle().as_dict()
    # Only registered devices may read the key directory.
    assert client.get("/v1/devices/alice-device/bundle").status_code == 401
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
    # Someone else's message looks exactly like one that does not exist, so a
    # caller cannot probe which message IDs are in use.
    denied = client.post(f"/v1/messages/{message_id}/ack", headers=auth(charlie_token))
    missing = client.post(f"/v1/messages/{message_id + 1000}/ack", headers=auth(charlie_token))
    assert (denied.status_code, denied.json()) == (missing.status_code, missing.json())
    assert denied.status_code == 404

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


def _envelope(sender: IdentityKeyPair, recipient: IdentityKeyPair) -> dict:
    return SessionState.initiate(sender, recipient.public_bundle()).encrypt(b"hi").as_dict()


@pytest.fixture
def pair(client: TestClient):
    alice = IdentityKeyPair.generate("alice-device")
    bob = IdentityKeyPair.generate("bob-device")
    return alice, bob, register(client, alice), register(client, bob)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("client_message_id", "x" * 5000),
        ("client_message_id", "not-a-uuid"),
        ("client_message_id", "6F9619FF-8B86-4011-B42D-00C04FC964FF"),
        ("session_id", "not-a-uuid-" + "y" * 200),
        ("version", 99),
        ("sender_device_id", "a" * 500),
        ("recipient_device_id", "b" * 500),
    ],
    ids=[
        "huge-message-id",
        "non-uuid-message-id",
        "uppercase-message-id",
        "non-uuid-session-id",
        "unknown-version",
        "huge-sender",
        "huge-recipient",
    ],
)
def test_envelope_fields_are_validated_before_storage(client: TestClient, pair, field, value):
    # These used to be accepted; on PostgreSQL an oversized one crashed the request (500).
    alice, bob, alice_token, _ = pair
    body = _envelope(alice, bob)
    body[field] = value
    response = client.post("/v1/messages", headers=auth(alice_token), json=body)
    assert response.status_code == 422, response.text


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("version", 2),
        ("session_id", "z" * 300),
        ("initiator_device_id", "a" * 500),
        ("ephemeral_public_key_b64", "A" * 5000),
        ("signature_b64", "A" * 5000),
    ],
    ids=["version", "session-id", "initiator", "ephemeral-key", "signature"],
)
def test_session_init_fields_are_validated(client: TestClient, pair, field, value):
    alice, bob, alice_token, _ = pair
    body = _envelope(alice, bob)
    body["session_init"][field] = value
    response = client.post("/v1/messages", headers=auth(alice_token), json=body)
    assert response.status_code == 422, response.text


def test_a_forged_session_init_signature_is_rejected(client: TestClient, pair):
    alice, bob, alice_token, _ = pair
    mallory = IdentityKeyPair.generate("mallory-device")
    body = _envelope(alice, bob)
    body["session_init"]["signature_b64"] = _envelope(mallory, bob)["session_init"]["signature_b64"]
    response = client.post("/v1/messages", headers=auth(alice_token), json=body)
    assert response.status_code == 422
    assert "signature" in response.json()["detail"]


@pytest.mark.parametrize("mismatch", ["message_number", "session_id", "initiator", "responder"])
def test_session_init_must_match_its_envelope(client: TestClient, pair, mismatch):
    alice, bob, alice_token, _ = pair
    body = _envelope(alice, bob)
    if mismatch == "message_number":
        body["message_number"] = 1
    elif mismatch == "session_id":
        body["session_init"]["session_id"] = str(uuid.uuid4())
    elif mismatch == "initiator":
        body["session_init"]["initiator_device_id"] = "bob-device"
    else:
        body["session_init"]["responder_device_id"] = "alice-device"
    response = client.post("/v1/messages", headers=auth(alice_token), json=body)
    assert response.status_code == 422


def test_out_of_range_message_ids_are_rejected(client: TestClient, pair):
    _, _, alice_token, _ = pair
    huge = 10**30
    assert client.post(f"/v1/messages/{huge}/ack", headers=auth(alice_token)).status_code == 422
    inbox = client.get("/v1/messages/inbox", headers=auth(alice_token), params={"cursor": huge})
    assert inbox.status_code == 422
