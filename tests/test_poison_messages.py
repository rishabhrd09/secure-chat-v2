"""Poison messages must not wedge the inbox (v1 gap: one bad envelope blocked sync forever)."""

from __future__ import annotations

import base64
import json
import os
import uuid

import pytest
from sqlalchemy import delete, select, update

from secure_chat_foundation.api.models import Device as DeviceRow
from secure_chat_foundation.api.models import EncryptedMessage
from secure_chat_foundation.client import cli
from secure_chat_foundation.client.api_client import RelayClient
from secure_chat_foundation.crypto.encoding import EncodingError
from secure_chat_foundation.crypto.identity import IdentityKeyPair
from secure_chat_foundation.crypto.ratchet import RatchetError, ReplayDetected, SkipLimitExceeded
from secure_chat_foundation.crypto.session import (
    AuthenticationFailed,
    EnvelopeMismatch,
    SessionError,
    SessionState,
)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _junk_envelope(sender: str, recipient: str) -> dict[str, object]:
    return {
        "version": 1,
        "client_message_id": str(uuid.uuid4()),
        "session_id": str(uuid.uuid4()),
        "sender_device_id": sender,
        "recipient_device_id": recipient,
        "message_number": 0,
        "nonce_b64": _b64(os.urandom(12)),
        "ciphertext_b64": _b64(os.urandom(48)),
    }


def _post_raw(device, body: dict[str, object]) -> None:
    response = device.http.post(
        "/v1/messages",
        headers={"Authorization": f"Bearer {device.state.bearer_token}"},
        json=body,
    )
    assert response.status_code == 202, response.text


def _inbox_size(device) -> int:
    response = device.http.get(
        "/v1/messages/inbox",
        headers={"Authorization": f"Bearer {device.state.bearer_token}"},
    )
    return len(response.json()["messages"])


def test_junk_ahead_of_a_real_message_does_not_wedge_sync(make_device, capsys):
    alice, bob, charlie = (make_device(n) for n in ("alice-device", "bob-device", "charlie-device"))
    # More junk than one inbox page (100), queued before the real message.
    for _ in range(150):
        _post_raw(charlie, _junk_envelope(charlie.device_id, bob.device_id))
    alice.send(bob, "the real message")

    bob.sync()

    out = capsys.readouterr().out
    assert "<alice-device> the real message" in out
    state = bob.reload()
    assert len(state.quarantine) == 150
    assert {record.reason for record in state.quarantine} == {"unknown_session"}
    assert _inbox_size(bob) == 0


def test_forged_ciphertext_with_valid_session_init_is_quarantined(make_device, relay):
    bob = make_device("bob-device")
    mallory = make_device("mallory-device")
    session = SessionState.initiate(mallory.state.identity, bob.state.identity.public_bundle())
    envelope = session.encrypt(b"genuine").as_dict()
    envelope["ciphertext_b64"] = _b64(os.urandom(48))  # breaks the AES-GCM tag
    _post_raw(mallory, envelope)

    bob.sync()

    state = bob.reload()
    assert [record.reason for record in state.quarantine] == ["authentication_failed"]
    # Commit-after-verify also covers session creation: no half-built session is kept.
    assert state.sessions == {}
    with relay.app.state.session_factory() as db:
        row = db.scalars(select(EncryptedMessage)).one()
    assert row.disposition == "rejected"
    assert row.ciphertext_b64 is None


def _replant(relay, fields: dict[str, object]) -> None:
    """A compromised relay drops the tombstone and re-queues a delivered envelope."""
    with relay.app.state.session_factory() as db:
        db.execute(delete(EncryptedMessage))
        db.add(EncryptedMessage(**fields))
        db.commit()


def test_replay_planted_by_a_malicious_relay_is_never_shown_twice(make_device, relay, capsys):
    alice, bob = make_device("alice-device"), make_device("bob-device")
    alice.send(bob, "only once")
    with relay.app.state.session_factory() as db:
        original = db.scalars(select(EncryptedMessage)).one()
        replay_fields = {
            column: getattr(original, column)
            for column in (
                "client_message_id",
                "version",
                "session_id",
                "sender_device_id",
                "recipient_device_id",
                "message_number",
                "nonce_b64",
                "ciphertext_b64",
                "session_init_json",
                "envelope_sha256",
            )
        }
    bob.sync()
    assert "<alice-device> only once" in capsys.readouterr().out

    # De-duplication keys on (sender, client_message_id), which is bound into the
    # AEAD associated data; the relay-chosen server ID cannot be trusted (SQLite
    # even reuses it here), so the replay is recognised and discarded.
    _replant(relay, replay_fields)
    bob.sync()
    assert "only once" not in capsys.readouterr().out
    assert bob.reload().quarantine == []

    # Defence in depth: even with the de-duplication cache evicted, the receive
    # ratchet rejects the reused message key and sync carries on.
    _replant(relay, replay_fields)
    bob.state.processed_message_keys.clear()
    bob.sync()
    assert "only once" not in capsys.readouterr().out
    assert [record.reason for record in bob.reload().quarantine] == ["replay"]


def test_peer_key_change_holds_that_message_without_blocking_others(make_device, relay, capsys):
    alice, bob, dave = (make_device(n) for n in ("alice-device", "bob-device", "dave-device"))
    alice.send(bob, "from alice")
    bob.sync()
    capsys.readouterr()
    alice.send(bob, "second from alice")
    dave.send(bob, "from dave")

    # A malicious directory substitutes a different, validly self-signed key for Alice.
    impostor = IdentityKeyPair.generate("alice-device").public_bundle()
    with relay.app.state.session_factory() as db:
        row = db.get(DeviceRow, "alice-device")
        assert row is not None
        row.agreement_public_key_b64 = impostor.agreement_public_key_b64
        row.signing_public_key_b64 = impostor.signing_public_key_b64
        row.bundle_signature_b64 = impostor.bundle_signature_b64
        db.commit()

    bob.sync()

    out = capsys.readouterr().out
    assert "<dave-device> from dave" in out
    assert "second from alice" not in out
    assert "held" in out and "alice-device" in out
    assert _inbox_size(bob) == 1  # Alice's message is kept for after verification.


def test_quarantine_records_hold_no_message_content(make_device):
    bob, charlie = make_device("bob-device"), make_device("charlie-device")
    junk = _junk_envelope(charlie.device_id, bob.device_id)
    _post_raw(charlie, junk)

    bob.sync()

    record = bob.reload().quarantine[0].to_dict()
    assert set(record) == {
        "server_message_id",
        "sender_device_id",
        "session_id",
        "message_number",
        "reason",
        "envelope_sha256",
        "quarantined_at",
    }
    assert str(junk["ciphertext_b64"]) not in str(record)


def test_a_forged_session_start_planted_by_the_relay_is_quarantined(make_device, relay):
    # The relay verifies session-start signatures, so only a malicious relay could
    # deliver a forged one; the client must refuse it on its own.
    alice, bob = make_device("alice-device"), make_device("bob-device")
    mallory = IdentityKeyPair.generate("mallory-device")
    bob_bundle = bob.state.identity.public_bundle()
    envelope = SessionState.initiate(alice.state.identity, bob_bundle).encrypt(b"x").as_dict()
    forged = SessionState.initiate(mallory, bob_bundle).encrypt(b"x").as_dict()
    envelope["session_init"]["signature_b64"] = forged["session_init"]["signature_b64"]
    with relay.app.state.session_factory() as db:
        db.add(
            EncryptedMessage(
                **{
                    key: envelope[key]
                    for key in (
                        "client_message_id",
                        "version",
                        "session_id",
                        "sender_device_id",
                        "recipient_device_id",
                        "message_number",
                        "nonce_b64",
                        "ciphertext_b64",
                    )
                },
                session_init_json=json.dumps(envelope["session_init"], sort_keys=True),
                envelope_sha256="0" * 64,
            )
        )
        db.commit()

    bob.sync()
    state = bob.reload()
    assert [record.reason for record in state.quarantine] == ["invalid_session_init"]
    assert state.sessions == {}


@pytest.mark.parametrize(
    ("tamper", "reason"),
    [
        # Far ahead of the receiving chain: refused before any key is derived.
        ({"message_number": 60}, "skip_limit"),
        # A real envelope from Alice's session, relabelled as Charlie's.
        ({"sender_device_id": "charlie-device"}, "envelope_mismatch"),
    ],
)
def test_a_relabelled_envelope_is_quarantined_with_its_reason(make_device, relay, tamper, reason):
    alice, bob = make_device("alice-device"), make_device("bob-device")
    make_device("charlie-device")
    alice.send(bob, "first")
    bob.sync()
    alice.send(bob, "second")
    with relay.app.state.session_factory() as db:
        db.execute(
            update(EncryptedMessage).where(EncryptedMessage.purged_at.is_(None)).values(**tamper)
        )
        db.commit()

    report = bob.sync()
    assert report.delivered == []
    assert [record.reason for record in bob.reload().quarantine] == [reason]


def test_an_envelope_that_does_not_parse_is_quarantined(make_device, monkeypatch):
    # The relay validates what it serves, so only a malicious relay could send this.
    bob = make_device("bob-device")
    pages = iter(
        [
            {"messages": [{"message_id": 7, "version": 1}], "next_cursor": 7},
            {"messages": [], "next_cursor": 7},
        ]
    )
    acks: list[tuple[int, dict[str, object]]] = []
    monkeypatch.setattr(RelayClient, "inbox", lambda _self, **_page: next(pages))
    monkeypatch.setattr(
        RelayClient, "ack", lambda _self, message_id, **kwargs: acks.append((message_id, kwargs))
    )

    report = bob.sync()
    assert [record.reason for record in report.quarantined] == ["malformed"]
    assert acks == [(7, {"disposition": "rejected", "reason": "malformed"})]


@pytest.mark.parametrize(
    ("failure", "reason"),
    [
        (AuthenticationFailed("tag"), "authentication_failed"),
        (EnvelopeMismatch("sender"), "envelope_mismatch"),
        (ReplayDetected("used"), "replay"),
        (SkipLimitExceeded("gap"), "skip_limit"),
        # Their base classes, and anything else that stops a message opening.
        (SessionError("other"), "malformed"),
        (RatchetError("other"), "malformed"),
        (EncodingError("base64"), "malformed"),
        (ValueError("other"), "malformed"),
    ],
)
def test_each_failure_is_reported_with_a_content_free_reason(failure, reason):
    assert cli._failure_reason(failure) == reason
