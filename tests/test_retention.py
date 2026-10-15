"""Relay retention: ciphertext is deleted once delivered (v2 gap: v1 kept it forever)."""

from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy import select

from secure_chat_foundation.api.models import AuditEvent, EncryptedMessage, utc_now
from secure_chat_foundation.crypto.identity import IdentityKeyPair
from secure_chat_foundation.crypto.session import SessionState

from relay_helpers import auth, register


@pytest.fixture
def queued(relay):
    alice = IdentityKeyPair.generate("alice-device")
    bob = IdentityKeyPair.generate("bob-device")
    alice_token = register(relay.http, alice)
    bob_token = register(relay.http, bob)
    session = SessionState.initiate(alice, bob.public_bundle())
    envelope = session.encrypt(b"delete me after delivery")
    sent = relay.http.post("/v1/messages", headers=auth(alice_token), json=envelope.as_dict())
    assert sent.status_code == 202, sent.text
    return relay, envelope, int(sent.json()["message_id"]), alice_token, bob_token


def _row(relay, message_id: int) -> EncryptedMessage:
    with relay.app.state.session_factory() as session:
        row = session.get(EncryptedMessage, message_id)
        assert row is not None
        return row


def test_ciphertext_is_purged_after_delivery(queued):
    relay, _envelope, message_id, _alice_token, bob_token = queued
    assert _row(relay, message_id).ciphertext_b64 is not None

    acked = relay.http.post(f"/v1/messages/{message_id}/ack", headers=auth(bob_token))
    assert acked.status_code == 200

    row = _row(relay, message_id)
    assert row.ciphertext_b64 is None
    assert row.nonce_b64 is None
    assert row.session_init_json is None
    assert row.purged_at is not None
    assert row.disposition == "delivered"


def test_resend_after_purge_is_still_idempotent(queued):
    relay, envelope, message_id, alice_token, bob_token = queued
    relay.http.post(f"/v1/messages/{message_id}/ack", headers=auth(bob_token))

    again = relay.http.post("/v1/messages", headers=auth(alice_token), json=envelope.as_dict())
    assert again.status_code == 202
    assert again.json() == {"message_id": message_id, "duplicate": True}

    altered = envelope.as_dict()
    altered["ciphertext_b64"] = "A" * 40
    conflict = relay.http.post("/v1/messages", headers=auth(alice_token), json=altered)
    assert conflict.status_code == 409


def test_rejected_disposition_is_audited_without_content(queued):
    relay, _envelope, message_id, _alice_token, bob_token = queued
    rejected = relay.http.post(
        f"/v1/messages/{message_id}/ack",
        headers=auth(bob_token),
        json={"disposition": "rejected", "reason": "authentication_failed"},
    )
    assert rejected.status_code == 200
    assert _row(relay, message_id).disposition == "rejected"
    with relay.app.state.session_factory() as session:
        outcomes = session.scalars(
            select(AuditEvent.outcome).where(AuditEvent.event_type == "message_ack")
        ).all()
    assert outcomes == ["rejected:authentication_failed"]


@pytest.mark.parametrize(
    "body",
    [
        {"disposition": "bogus"},
        {"disposition": "rejected"},
        {"disposition": "delivered", "reason": "replay"},
        {"disposition": "rejected", "reason": "not-a-reason"},
    ],
)
def test_invalid_ack_bodies_are_rejected(queued, body):
    relay, _envelope, message_id, _alice_token, bob_token = queued
    response = relay.http.post(f"/v1/messages/{message_id}/ack", headers=auth(bob_token), json=body)
    assert response.status_code == 422


def test_purge_removes_expired_undelivered_ciphertext_and_old_tombstones(queued):
    from secure_chat_foundation.api.retention import purge_expired

    relay, _envelope, message_id, _alice_token, _bob_token = queued
    with relay.app.state.session_factory() as session:
        row = session.get(EncryptedMessage, message_id)
        assert row is not None
        row.created_at = utc_now() - timedelta(days=31)
        session.commit()

    with relay.app.state.session_factory() as session:
        result = purge_expired(session, undelivered_ttl_days=30, tombstone_ttl_days=90)
    assert result.expired_undelivered == 1
    row = _row(relay, message_id)
    assert row.ciphertext_b64 is None
    assert row.disposition == "expired"

    inbox = relay.http.get("/v1/messages/inbox", headers=auth(_bob_token))
    assert inbox.json()["messages"] == []

    with relay.app.state.session_factory() as session:
        stale = session.get(EncryptedMessage, message_id)
        assert stale is not None
        stale.purged_at = utc_now() - timedelta(days=91)
        session.commit()
    with relay.app.state.session_factory() as session:
        result = purge_expired(session, undelivered_ttl_days=30, tombstone_ttl_days=90)
    assert result.deleted_tombstones == 1
