from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass

import pytest
from fastapi.testclient import TestClient

from secure_chat_foundation.api.app import create_app
from secure_chat_foundation.api.logs import JsonFormatter
from secure_chat_foundation.api.models import EncryptedMessage
from secure_chat_foundation.api.schemas import MessageCreateRequest
from secure_chat_foundation.crypto.identity import IdentityKeyPair
from secure_chat_foundation.crypto.session import EncryptedEnvelope, SessionState

from relay_helpers import auth, bundle, register


@pytest.fixture
def client(make_settings):
    with TestClient(create_app(make_settings(rate_limit_requests=1000))) as test_client:
        yield test_client


@dataclass(frozen=True)
class Conversation:
    """Alice has encrypted a message to Bob; Charlie is registered but not part of it."""

    # Each device's Authorization header.
    alice: dict[str, str]
    bob: dict[str, str]
    charlie: dict[str, str]
    envelope: EncryptedEnvelope


@pytest.fixture
def conversation(client: TestClient) -> Conversation:
    alice = IdentityKeyPair.generate("alice-device")
    bob = IdentityKeyPair.generate("bob-device")
    charlie = IdentityKeyPair.generate("charlie-device")
    headers = [auth(register(client, identity)) for identity in (alice, bob, charlie)]
    envelope = SessionState.initiate(alice, bob.public_bundle()).encrypt(
        b"server must not see this plaintext"
    )
    return Conversation(*headers, envelope=envelope)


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


def test_message_delivery_idempotency_and_bola_protection(
    client: TestClient, conversation: Conversation
):
    alice, bob, charlie = conversation.alice, conversation.bob, conversation.charlie
    envelope = conversation.envelope

    sent = client.post("/v1/messages", headers=alice, json=envelope.as_dict())
    assert sent.status_code == 202, sent.text
    message_id = sent.json()["message_id"]
    assert sent.json()["duplicate"] is False

    duplicate = client.post("/v1/messages", headers=alice, json=envelope.as_dict())
    assert duplicate.status_code == 202
    assert duplicate.json() == {"message_id": message_id, "duplicate": True}

    bob_inbox = client.get("/v1/messages/inbox", headers=bob)
    assert bob_inbox.status_code == 200
    assert len(bob_inbox.json()["messages"]) == 1
    stored = bob_inbox.json()["messages"][0]
    assert stored["ciphertext_b64"] == envelope.ciphertext_b64
    assert "server must not see" not in str(stored)

    assert client.get("/v1/messages/inbox", headers=charlie).json()["messages"] == []
    # Someone else's message looks exactly like one that does not exist, so a
    # caller cannot probe which message IDs are in use.
    denied = client.post(f"/v1/messages/{message_id}/ack", headers=charlie)
    missing = client.post(f"/v1/messages/{message_id + 1000}/ack", headers=charlie)
    assert (denied.status_code, denied.json()) == (missing.status_code, missing.json())
    assert denied.status_code == 404

    acknowledged = client.post(f"/v1/messages/{message_id}/ack", headers=bob)
    assert acknowledged.status_code == 200
    assert client.get("/v1/messages/inbox", headers=bob).json()["messages"] == []


def test_sender_is_bound_to_authenticated_device(client: TestClient, conversation: Conversation):
    # Charlie has a valid token, but the envelope names Alice as its sender.
    response = client.post(
        "/v1/messages", headers=conversation.charlie, json=conversation.envelope.as_dict()
    )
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


def test_a_refused_message_is_not_logged_as_queued(client: TestClient, conversation, caplog):
    caplog.set_level(logging.INFO, logger="secure_chat_foundation.audit")
    first = conversation.envelope.as_dict()
    client.post("/v1/messages", headers=conversation.alice, json=first)
    conflict = {**first, "client_message_id": str(uuid.uuid4())}
    refused = client.post("/v1/messages", headers=conversation.alice, json=conflict)
    assert refused.status_code == 409
    queued = [record.__dict__ for record in caplog.records if record.event == "message_queued"]
    assert [entry["resource_id"] for entry in queued] == [first["client_message_id"]]


def test_messages_need_a_recipient_who_exists_and_is_someone_else(client, conversation):
    envelope = conversation.envelope.as_dict()
    del envelope["session_init"]
    for recipient, status in (("nobody-device", 404), ("alice-device", 422)):
        body = {**envelope, "recipient_device_id": recipient}
        response = client.post("/v1/messages", headers=conversation.alice, json=body)
        assert response.status_code == status, response.text
    unknown = client.get("/v1/devices/nobody-device/bundle", headers=conversation.alice)
    assert unknown.status_code == 404


def test_one_damaged_row_does_not_block_the_inbox(client: TestClient, pair, caplog):
    # Only a damaged database gets here. It used to be a 500 for every fetch, with the
    # stored value in the log.
    alice, bob, alice_token, bob_token = pair
    damaged, good = (
        client.post("/v1/messages", headers=auth(alice_token), json=_envelope(alice, bob)).json()
        for _ in range(2)
    )
    with client.app.state.session_factory() as session:
        row = session.get(EncryptedMessage, damaged["message_id"])
        row.nonce_b64 = "DAMAGED"
        session.commit()
    inbox = client.get("/v1/messages/inbox", headers=auth(bob_token)).json()
    assert [message["message_id"] for message in inbox["messages"]] == [good["message_id"]]
    [entry] = [r for r in caplog.records if r.__dict__.get("event") == "message_damaged"]
    assert "DAMAGED" not in JsonFormatter().format(entry)


def test_a_nul_byte_in_a_name_is_not_a_server_error(client: TestClient, pair):
    # PostgreSQL refuses such text; SQLite just finds nobody by that name.
    _, _, alice_token, _ = pair
    engine = client.app.state.session_factory.kw["bind"]
    response = client.get("/v1/devices/bob%00device/bundle", headers=auth(alice_token))
    assert response.status_code == (422 if engine.dialect.name == "postgresql" else 404)


def test_validation_errors_do_not_quote_what_was_sent():
    with pytest.raises(ValueError, match="nonce_b64") as invalid:
        MessageCreateRequest.model_validate({"nonce_b64": "PRIVATE"})
    assert "PRIVATE" not in str(invalid.value)


def test_two_registrations_racing_for_one_name_have_one_winner(client: TestClient, monkeypatch):
    # Both pass the "is it taken" check; the database decides.
    register(client, IdentityKeyPair.generate("alice-device"))
    monkeypatch.setattr("sqlalchemy.orm.Session.get", lambda *_args, **_kwargs: None)
    late = client.post("/v1/devices/register", json=bundle("alice-device"))
    assert (late.status_code, late.json()) == (409, {"detail": "device_id is already registered"})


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
        ("nonce_b64", "not base64"),
        ("nonce_b64", "AAAA"),
        ("ciphertext_b64", "not base64"),
        ("ciphertext_b64", "AAAA"),
    ],
    ids=[
        "huge-message-id",
        "non-uuid-message-id",
        "uppercase-message-id",
        "non-uuid-session-id",
        "unknown-version",
        "huge-sender",
        "huge-recipient",
        "nonce-not-base64",
        "nonce-too-short",
        "ciphertext-not-base64",
        "ciphertext-without-tag",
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


@pytest.mark.parametrize(
    ("page_bytes", "expected_pages"),
    [
        (100_000, [[0, 1], [2, 3]]),
        # A message larger than the budget still gets a page of its own.
        (10_000, [[0], [1], [2], [3]]),
    ],
)
def test_inbox_pages_are_capped_by_size(make_settings, page_bytes, expected_pages):
    with TestClient(create_app(make_settings(inbox_page_bytes=page_bytes))) as client:
        alice = IdentityKeyPair.generate("alice-device")
        bob = IdentityKeyPair.generate("bob-device")
        alice_headers = auth(register(client, alice))
        bob_headers = auth(register(client, bob))
        session = SessionState.initiate(alice, bob.public_bundle())
        sent = []
        for index in range(4):
            # About 40 KB once encrypted and base64-encoded.
            envelope = session.encrypt(bytes([index]) * 30_000)
            response = client.post("/v1/messages", headers=alice_headers, json=envelope.as_dict())
            sent.append(response.json()["message_id"])
        pages: list[list[int]] = []
        cursor = 0
        while True:
            page = client.get(
                "/v1/messages/inbox", headers=bob_headers, params={"cursor": cursor, "limit": 100}
            ).json()
            if not page["messages"]:
                break
            pages.append([sent.index(message["message_id"]) for message in page["messages"]])
            cursor = page["next_cursor"]
    assert pages == expected_pages


def test_out_of_range_message_ids_are_rejected(client: TestClient, pair):
    _, _, alice_token, _ = pair
    huge = 10**30
    assert client.post(f"/v1/messages/{huge}/ack", headers=auth(alice_token)).status_code == 422
    inbox = client.get("/v1/messages/inbox", headers=auth(alice_token), params={"cursor": huge})
    assert inbox.status_code == 422
