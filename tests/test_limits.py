"""No single device or address can use up the relay: its disk, its database or its time."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event
from starlette.websockets import WebSocketDisconnect

from secure_chat_foundation.crypto.identity import IdentityKeyPair
from secure_chat_foundation.crypto.session import SessionState

from relay_helpers import ORIGIN, auth, bundle, register


@pytest.fixture
def people(relay) -> dict[str, tuple[IdentityKeyPair, dict[str, str]]]:
    """Each person's keys and Authorization header."""
    keys = [IdentityKeyPair.generate(f"{name}-device") for name in ("alice", "bob", "carol")]
    return {key.device_id: (key, auth(register(relay.http, key))) for key in keys}


def _send(relay, people, sender: str, recipient: str):
    keys, headers = people[sender]
    envelope = SessionState.initiate(keys, people[recipient][0].public_bundle()).encrypt(b"hi")
    return envelope, relay.http.post("/v1/messages", headers=headers, json=envelope.as_dict())


@pytest.mark.parametrize("relay_settings", [{"max_undelivered_per_sender": 2}])
def test_a_sender_cannot_fill_the_disk_with_undelivered_messages(relay, people):
    first, accepted = _send(relay, people, "alice-device", "bob-device")
    assert _send(relay, people, "alice-device", "carol-device")[1].status_code == 202
    _, full = _send(relay, people, "alice-device", "bob-device")
    # A 5xx: the client keeps the message and sends it later. A 4xx would discard it.
    assert (full.status_code, full.json()) == (
        507,
        {"detail": "too many of your messages are still waiting for delivery"},
    )
    # Nobody else is held up, and a retry of an accepted message still gets its answer.
    assert _send(relay, people, "carol-device", "bob-device")[1].status_code == 202
    again = relay.http.post("/v1/messages", headers=people["alice-device"][1], json=first.as_dict())
    assert (again.status_code, again.json()["duplicate"]) == (202, True)

    message_id = accepted.json()["message_id"]
    relay.http.post(f"/v1/messages/{message_id}/ack", headers=people["bob-device"][1])
    assert _send(relay, people, "alice-device", "bob-device")[1].status_code == 202


def test_an_inbox_page_is_small_even_when_every_message_is_not(relay, people):
    # At 1 MB a page, 110 clients that ask and never read took 200 MB of the proxy's memory.
    alice, headers = people["alice-device"]
    session = SessionState.initiate(alice, people["bob-device"][0].public_bundle())
    for _ in range(4):
        body = session.encrypt(b"x" * 120_000).as_dict()
        assert relay.http.post("/v1/messages", headers=headers, json=body).status_code == 202
    page = relay.http.get("/v1/messages/inbox", headers=people["bob-device"][1])
    assert len(page.json()["messages"]) == 1
    assert len(page.content) < 256 * 1024


@pytest.mark.parametrize("relay_settings", [{"max_undelivered_per_sender": 2}])
def test_starting_again_with_a_new_device_does_not_get_round_the_limit(relay, people):
    # Found while documenting the limit: messages from revoked devices stayed in the queue.
    for name in ("mallory-1", "mallory-2", "mallory-3"):
        keys = IdentityKeyPair.generate(name)
        people[name] = (keys, auth(register(relay.http, keys)))
        statuses = [_send(relay, people, name, "bob-device")[1].status_code for _ in range(3)]
        assert statuses == [202, 202, 507]
        revoked = relay.http.post("/v1/devices/me/revoke", headers=people[name][1])
        assert revoked.json()["purged_messages"] == 2
    inbox = relay.http.get("/v1/messages/inbox", headers=people["bob-device"][1])
    assert inbox.json()["messages"] == []


@pytest.mark.parametrize("relay_settings", [{"max_active_devices": 2}])
def test_one_invite_token_cannot_register_devices_without_end(relay):
    alice = register(relay.http, IdentityKeyPair.generate("alice-device"))
    register(relay.http, IdentityKeyPair.generate("bob-device"))
    full = relay.http.post("/v1/devices/register", json=bundle("carol-device"))
    assert (full.status_code, full.json()) == (
        507,
        {"detail": "this relay has no room for another device"},
    )
    relay.http.post("/v1/devices/me/revoke", headers=auth(alice))
    register(relay.http, IdentityKeyPair.generate("carol-device"))


@pytest.mark.parametrize("relay_settings", [{"rate_limit_requests": 5}])
def test_a_device_has_one_rate_limit_however_many_addresses_it_uses(relay, people):
    headers = people["alice-device"][1]
    statuses = [
        TestClient(relay.app, client=(f"203.0.113.{host}", 1))
        .get("/v1/messages/inbox", headers=headers)
        .status_code
        for host in range(8)
    ]
    assert statuses == [200] * 5 + [429] * 3
    # The limit belongs to the device, not to the address it shares with others.
    assert relay.http.get("/v1/messages/inbox", headers=people["bob-device"][1]).status_code == 200


@pytest.mark.parametrize("relay_settings", [{"rate_limit_requests": 3}])
def test_an_address_that_keeps_failing_to_sign_in_is_refused_without_a_lookup(relay, people):
    guesser = TestClient(relay.app, client=("203.0.113.7", 1))
    wrong = [auth("x" * 43), auth("y" * 43), {}]
    assert [guesser.get("/v1/messages/inbox", headers=h).status_code for h in wrong] == [401] * 3

    statements: list[str] = []
    engine = relay.app.state.session_factory.kw["bind"]
    event.listen(engine, "before_cursor_execute", lambda *args: statements.append(args[2]))
    refused = guesser.get("/v1/messages/inbox", headers=auth("z" * 43))
    assert refused.status_code == 429
    assert int(refused.headers["retry-after"]) <= 60
    assert statements == []
    # Other addresses are not affected, and signing in never counts as a failure.
    for name in ("alice-device", "alice-device", "bob-device", "bob-device"):
        inbox = relay.http.get("/v1/messages/inbox", headers=people[name][1])
        assert inbox.status_code == 200


@pytest.mark.parametrize("relay_settings", [{"rate_limit_requests": 5}])
def test_a_signed_in_socket_cannot_send_frames_without_end(relay, people):
    # Found by the review: 20,000 pings in a second slowed every other request down.
    ticket = relay.http.post("/v1/ws-ticket", headers=people["alice-device"][1]).json()["ticket"]
    with relay.http.websocket_connect("/v1/ws", headers=ORIGIN) as socket:
        socket.send_json({"type": "auth", "ticket": ticket})
        assert socket.receive_json()["type"] == "ready"
        for _ in range(5):
            socket.send_json({"type": "ping"})
            assert socket.receive_json() == {"type": "pong"}
        socket.send_json({"type": "ping"})
        with pytest.raises(WebSocketDisconnect) as closed:
            socket.receive_json()
    assert (closed.value.code, closed.value.reason) == (1008, "rate limit exceeded")
