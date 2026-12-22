"""Relay retention: ciphertext is deleted once delivered (v2 gap: v1 kept it forever)."""

from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy import event, func, select, update

from secure_chat_foundation.api import admin, retention
from secure_chat_foundation.api.models import AuditEvent, Device, EncryptedMessage, utc_now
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
    relay, _envelope, message_id, _alice_token, _bob_token = queued
    with relay.app.state.session_factory() as session:
        row = session.get(EncryptedMessage, message_id)
        assert row is not None
        row.created_at = utc_now() - timedelta(days=31)
        session.commit()

    with relay.app.state.session_factory() as session:
        result = retention.purge_expired(session, undelivered_ttl_days=30, tombstone_ttl_days=90)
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
        result = retention.purge_expired(session, undelivered_ttl_days=30, tombstone_ttl_days=90)
    assert result.deleted_tombstones == 1


def test_acknowledging_twice_changes_nothing(queued):
    relay, _envelope, message_id, _alice_token, bob_token = queued
    path = f"/v1/messages/{message_id}/ack"
    late = {"disposition": "rejected", "reason": "replay"}
    first = relay.http.post(path, headers=auth(bob_token))
    second = relay.http.post(path, headers=auth(bob_token), json=late)
    assert first.json() == second.json() == {"message_id": message_id, "acknowledged": True}
    assert _row(relay, message_id).disposition == "delivered"


def _queue_copies(relay, message_id: int, count: int) -> None:
    """Queue more messages like the one there is, without going through the API."""
    columns = [column for column in EncryptedMessage.__table__.columns if column.name != "id"]
    with relay.app.state.session_factory() as session:
        original = session.get(EncryptedMessage, message_id)
        values = {column.name: getattr(original, column.name) for column in columns}
        for index in range(count):
            unique = {"client_message_id": f"copy-{index}", "message_number": index + 1}
            session.add(EncryptedMessage(**{**values, **unique}))
        session.commit()


def _contents_left(relay) -> int:
    with relay.app.state.session_factory() as session:
        left = select(func.count()).where(EncryptedMessage.ciphertext_b64.is_not(None))
        return session.scalar(left)


@pytest.mark.parametrize("cause", ["revoked", "expired"])
def test_a_purge_works_in_batches_and_never_loads_a_message(queued, monkeypatch, cause):
    # A queue can be larger than the relay's memory: loading it is what used to crash.
    relay, _envelope, message_id, _alice_token, bob_token = queued
    _queue_copies(relay, message_id, 6)
    monkeypatch.setattr(retention, "BATCH_SIZE", 3)
    statements: list[str] = []
    engine = relay.app.state.session_factory.kw["bind"]
    if cause == "expired":
        with relay.app.state.session_factory() as session:
            session.execute(update(EncryptedMessage).values(created_at=utc_now() - timedelta(31)))
            session.commit()
    event.listen(engine, "before_cursor_execute", lambda *args: statements.append(args[2]))
    if cause == "revoked":
        answer = relay.http.post("/v1/devices/me/revoke", headers=auth(bob_token))
        assert answer.json()["purged_messages"] == 7
    else:
        with relay.app.state.session_factory() as session:
            result = retention.purge_expired(
                session, undelivered_ttl_days=30, tombstone_ttl_days=90
            )
        assert result.expired_undelivered == 7
    updates = [line for line in statements if line.startswith("UPDATE encrypted_messages")]
    loaded = [line for line in statements if line.startswith("SELECT") and "ciphertext" in line]
    assert (len(updates), loaded) == (3, [])
    assert _contents_left(relay) == 0


@pytest.mark.parametrize(
    ("revoked", "disposition"),
    [("bob-device", "recipient_revoked"), ("alice-device", "sender_revoked")],
)
def test_a_message_sent_during_a_revocation_is_purged_later(queued, revoked, disposition):
    # The request had passed the "is it revoked" checks, but was stored after the purge.
    # Nobody would ever read it, and it stayed for 30 days.
    relay, _envelope, message_id, _alice_token, _bob_token = queued
    with relay.app.state.session_factory() as session:
        session.execute(update(Device).where(Device.id == revoked).values(revoked=True))
        session.commit()
        result = retention.purge_expired(session, undelivered_ttl_days=30, tombstone_ttl_days=90)
    assert (result.revoked_undelivered, result.expired_undelivered) == (1, 0)
    row = _row(relay, message_id)
    assert (row.ciphertext_b64, row.disposition) == (None, disposition)


def test_the_operator_can_purge_by_hand(queued, monkeypatch, capsys):
    relay, _envelope, message_id, _alice_token, _bob_token = queued
    monkeypatch.setenv("SECURE_CHAT_DATABASE_URL", relay.database_url)
    with relay.app.state.session_factory() as session:
        session.execute(update(EncryptedMessage).values(created_at=utc_now() - timedelta(days=5)))
        session.commit()
    admin.main(["purge"])
    assert "expired undelivered messages: 0" in capsys.readouterr().out
    admin.main(["purge", "--undelivered-ttl-days", "4", "--tombstone-ttl-days", "1"])
    assert "expired undelivered messages: 1" in capsys.readouterr().out
    assert _row(relay, message_id).disposition == "expired"
    # 0 days would delete everything at once.
    with pytest.raises(SystemExit):
        admin.main(["purge", "--undelivered-ttl-days", "0"])
    assert "must be at least 1 day" in capsys.readouterr().err
