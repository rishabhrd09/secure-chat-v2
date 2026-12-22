"""Device revocation (v1 gap: a `revoked` column existed but nothing could set it)."""

from __future__ import annotations

import pytest
from sqlalchemy import select
from starlette.websockets import WebSocketDisconnect

from secure_chat_foundation.api.models import AuditEvent, EncryptedMessage
from secure_chat_foundation.api.routers import devices
from secure_chat_foundation.client import cli
from secure_chat_foundation.crypto.identity import IdentityKeyPair
from secure_chat_foundation.crypto.session import SessionState

from relay_helpers import ORIGIN, auth, register


def test_a_device_can_revoke_itself_and_its_token_stops_working(relay):
    token = register(relay.http, IdentityKeyPair.generate("alice-device"))
    revoked = relay.http.post(
        "/v1/devices/me/revoke", headers=auth(token), json={"reason": "compromised"}
    )
    assert revoked.status_code == 200, revoked.text
    assert revoked.json() == {"device_id": "alice-device", "revoked": True, "purged_messages": 0}

    assert relay.http.get("/v1/messages/inbox", headers=auth(token)).status_code == 401
    assert relay.http.post("/v1/ws-ticket", headers=auth(token)).status_code == 401
    with relay.app.state.session_factory() as db:
        outcomes = db.scalars(
            select(AuditEvent.outcome).where(AuditEvent.event_type == "device_revoked")
        ).all()
    assert outcomes == ["self:compromised"]


def test_revoked_device_is_gone_cannot_receive_and_cannot_be_reclaimed(relay):
    alice = IdentityKeyPair.generate("alice-device")
    bob = IdentityKeyPair.generate("bob-device")
    alice_token = register(relay.http, alice)
    bob_token = register(relay.http, bob)
    queued = SessionState.initiate(alice, bob.public_bundle()).encrypt(b"queued before revocation")
    sent = relay.http.post("/v1/messages", headers=auth(alice_token), json=queued.as_dict())
    message_id = sent.json()["message_id"]

    revoked = relay.http.post("/v1/devices/me/revoke", headers=auth(bob_token))
    assert revoked.json()["purged_messages"] == 1

    with relay.app.state.session_factory() as db:
        row = db.get(EncryptedMessage, message_id)
        assert row is not None
        assert row.ciphertext_b64 is None
        assert row.disposition == "recipient_revoked"

    bundle = relay.http.get("/v1/devices/bob-device/bundle", headers=auth(alice_token))
    assert bundle.status_code == 410
    later = SessionState.initiate(alice, bob.public_bundle()).encrypt(b"after revocation")
    refused = relay.http.post("/v1/messages", headers=auth(alice_token), json=later.as_dict())
    assert refused.status_code == 410

    squatter = IdentityKeyPair.generate("bob-device")
    reclaim = relay.http.post("/v1/devices/register", json=squatter.public_bundle().as_dict())
    assert reclaim.status_code == 409


def test_a_device_is_cut_off_even_if_its_queue_cannot_be_purged(relay, monkeypatch):
    # Found by the review: the queue was loaded into memory first. With enough messages in
    # it the relay ran out of memory, the revocation was lost, and the token kept working.
    def no_memory(*_args):
        raise MemoryError

    monkeypatch.setattr(devices, "purge_revoked", no_memory)
    token = register(relay.http, IdentityKeyPair.generate("bob-device"))
    ticket = relay.http.post("/v1/ws-ticket", headers=auth(token)).json()["ticket"]
    with relay.http.websocket_connect("/v1/ws", headers=ORIGIN) as socket:
        socket.send_json({"type": "auth", "ticket": ticket})
        assert socket.receive_json()["type"] == "ready"
        failed = relay.http.post("/v1/devices/me/revoke", headers=auth(token))
        with pytest.raises(WebSocketDisconnect) as closed:
            socket.receive_json()
    assert failed.status_code == 500
    assert (closed.value.code, closed.value.reason) == (1008, "device revoked")
    assert relay.http.get("/v1/messages/inbox", headers=auth(token)).status_code == 401


def test_operator_can_revoke_a_lost_device(relay, monkeypatch, capsys):
    from secure_chat_foundation.api import admin

    token = register(relay.http, IdentityKeyPair.generate("bob-device"))
    monkeypatch.setenv("SECURE_CHAT_DATABASE_URL", relay.database_url)
    admin.main(["revoke-device", "bob-device", "--reason", "lost"])
    assert "revoked bob-device" in capsys.readouterr().out
    assert relay.http.get("/v1/messages/inbox", headers=auth(token)).status_code == 401

    admin.main(["revoke-device", "bob-device", "--reason", "policy"])
    assert "already revoked (operator:lost)" in capsys.readouterr().out
    with pytest.raises(SystemExit, match="no device 'nobody-device'"):
        admin.main(["revoke-device", "nobody-device", "--reason", "lost"])


def test_cli_revoke_and_how_peers_handle_a_revoked_device(make_device, monkeypatch, capsys):
    # The relay drops what a revoked device had queued. This one does not, because a client
    # must not rely on it: the message may be on its way already, or the relay dishonest.
    monkeypatch.setattr(devices, "purge_revoked", lambda *_args: 0)
    alice, bob = make_device("alice-device"), make_device("bob-device")
    alice.send(bob, "hi bob")
    bob.sync()
    bob.send(alice, "sent just before bob's laptop was stolen")

    with pytest.raises(RuntimeError, match="--yes"):
        cli.revoke_device(
            bob.state, bob.store, reason="compromised", confirmed=False, http=bob.http
        )
    cli.revoke_device(bob.state, bob.store, reason="compromised", confirmed=True, http=bob.http)
    assert bob.reload().revoked_at is not None
    with pytest.raises(RuntimeError, match="revoked"):
        bob.sync()

    capsys.readouterr()
    report = alice.sync()
    # A revoked sender's queued messages are not shown: revocation may mean compromise.
    assert report.delivered == []
    assert [record.reason for record in report.quarantined] == ["sender_revoked"]
    assert "bob-device" in alice.reload().revoked_peers
    with pytest.raises(RuntimeError, match="revoked"):
        alice.send(bob, "are you there?")


def _socket_refused(relay, ticket: str) -> int:
    with relay.http.websocket_connect("/v1/ws", headers=ORIGIN) as ws:
        ws.send_json({"type": "auth", "ticket": ticket})
        with pytest.raises(WebSocketDisconnect) as closed:
            ws.receive_json()
    return closed.value.code


def test_a_ticket_issued_before_self_revocation_opens_no_socket(relay):
    token = register(relay.http, IdentityKeyPair.generate("alice-device"))
    ticket = relay.http.post("/v1/ws-ticket", headers=auth(token)).json()["ticket"]
    relay.http.post("/v1/devices/me/revoke", headers=auth(token))
    assert _socket_refused(relay, ticket) == 1008


def test_a_ticket_issued_before_operator_revocation_opens_no_socket(relay, monkeypatch, capsys):
    # The operator CLI runs in another process and cannot see the relay's in-memory
    # tickets, so the relay must check the database when a ticket is used.
    from secure_chat_foundation.api import admin

    token = register(relay.http, IdentityKeyPair.generate("bob-device"))
    ticket = relay.http.post("/v1/ws-ticket", headers=auth(token)).json()["ticket"]
    monkeypatch.setenv("SECURE_CHAT_DATABASE_URL", relay.database_url)
    admin.main(["revoke-device", "bob-device", "--reason", "lost"])
    assert _socket_refused(relay, ticket) == 1008
