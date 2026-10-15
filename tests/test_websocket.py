"""WebSocket notifications: the ticket travels in the first frame, never in the URL.

v1 accepted ``/v1/ws?ticket=...``, so single-use tickets could end up in proxy
logs, access logs and browser history.
"""

from __future__ import annotations

from contextlib import ExitStack

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from secure_chat_foundation.api.app import create_app
from secure_chat_foundation.api.websockets import MAX_SOCKETS_PER_DEVICE
from secure_chat_foundation.crypto.identity import IdentityKeyPair
from secure_chat_foundation.crypto.session import SessionState

ORIGIN = {"origin": "https://chat.test"}


@pytest.fixture
def client(make_settings):
    settings = make_settings(rate_limit_requests=1000, websocket_auth_timeout_seconds=0.3)
    with TestClient(create_app(settings)) as test_client:
        yield test_client


def _register(client: TestClient, identity: IdentityKeyPair) -> str:
    response = client.post("/v1/devices/register", json=identity.public_bundle().as_dict())
    assert response.status_code == 201, response.text
    return str(response.json()["bearer_token"])


def _ticket(client: TestClient, token: str) -> str:
    response = client.post("/v1/ws-ticket", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200, response.text
    return str(response.json()["ticket"])


def test_ticket_in_the_url_is_refused(client: TestClient):
    token = _register(client, IdentityKeyPair.generate("alice-device"))
    ticket = _ticket(client, token)
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(f"/v1/ws?ticket={ticket}", headers=ORIGIN) as websocket:
            websocket.receive_json()


def test_first_frame_authentication_then_ping(client: TestClient):
    token = _register(client, IdentityKeyPair.generate("alice-device"))
    with client.websocket_connect("/v1/ws", headers=ORIGIN) as websocket:
        websocket.send_json({"type": "auth", "ticket": _ticket(client, token)})
        assert websocket.receive_json() == {"type": "ready", "device_id": "alice-device"}
        websocket.send_json({"type": "ping"})
        assert websocket.receive_json() == {"type": "pong"}


def test_ticket_is_single_use(client: TestClient):
    token = _register(client, IdentityKeyPair.generate("alice-device"))
    ticket = _ticket(client, token)
    with client.websocket_connect("/v1/ws", headers=ORIGIN) as websocket:
        websocket.send_json({"type": "auth", "ticket": ticket})
        websocket.receive_json()
    with client.websocket_connect("/v1/ws", headers=ORIGIN) as websocket:
        websocket.send_json({"type": "auth", "ticket": ticket})
        with pytest.raises(WebSocketDisconnect) as closed:
            websocket.receive_json()
    assert closed.value.code == 1008


def test_origin_is_still_enforced(client: TestClient):
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/v1/ws", headers={"origin": "https://evil.test"}):
            pass


def test_connection_attempts_are_rate_limited(make_settings):
    with TestClient(create_app(make_settings(rate_limit_requests=1))) as client:
        with client.websocket_connect("/v1/ws", headers=ORIGIN):
            pass  # the one attempt this window allows
        with pytest.raises(WebSocketDisconnect) as refused:
            with client.websocket_connect("/v1/ws", headers=ORIGIN):
                pass
    assert (refused.value.code, refused.value.reason) == (1008, "rate limit exceeded")


def test_silent_connection_is_closed_after_the_auth_timeout(client: TestClient):
    with client.websocket_connect("/v1/ws", headers=ORIGIN) as websocket:
        with pytest.raises(WebSocketDisconnect) as closed:
            websocket.receive_json()
    assert closed.value.code == 1008


@pytest.mark.parametrize(
    "frame",
    [{"type": "ping"}, {"type": "auth"}, {"type": "auth", "ticket": 42}, {"ticket": "x" * 500}],
)
def test_malformed_first_frames_are_refused(client: TestClient, frame):
    with client.websocket_connect("/v1/ws", headers=ORIGIN) as websocket:
        websocket.send_json(frame)
        with pytest.raises(WebSocketDisconnect) as closed:
            websocket.receive_json()
    assert closed.value.code == 1008


def test_authenticated_socket_receives_message_available(client: TestClient):
    alice = IdentityKeyPair.generate("alice-device")
    bob = IdentityKeyPair.generate("bob-device")
    alice_token = _register(client, alice)
    bob_token = _register(client, bob)
    with client.websocket_connect("/v1/ws", headers=ORIGIN) as websocket:
        websocket.send_json({"type": "auth", "ticket": _ticket(client, alice_token)})
        websocket.receive_json()
        envelope = SessionState.initiate(bob, alice.public_bundle()).encrypt(b"ping alice")
        sent = client.post(
            "/v1/messages",
            headers={"Authorization": f"Bearer {bob_token}"},
            json=envelope.as_dict(),
        )
        assert sent.status_code == 202
        assert websocket.receive_json() == {
            "type": "message_available",
            "message_id": sent.json()["message_id"],
        }


def test_one_device_cannot_hold_unlimited_sockets(client: TestClient):
    token = _register(client, IdentityKeyPair.generate("alice-device"))
    with ExitStack() as stack:
        for _ in range(MAX_SOCKETS_PER_DEVICE):
            websocket = stack.enter_context(client.websocket_connect("/v1/ws", headers=ORIGIN))
            websocket.send_json({"type": "auth", "ticket": _ticket(client, token)})
            assert websocket.receive_json()["type"] == "ready"
        with client.websocket_connect("/v1/ws", headers=ORIGIN) as extra:
            extra.send_json({"type": "auth", "ticket": _ticket(client, token)})
            with pytest.raises(WebSocketDisconnect) as closed:
                extra.receive_json()
    assert closed.value.code == 1008


@pytest.mark.parametrize("frame", ["not json", b"\x00\x01binary"])
def test_a_malformed_frame_after_login_closes_the_socket(client: TestClient, frame):
    token = _register(client, IdentityKeyPair.generate("alice-device"))
    with client.websocket_connect("/v1/ws", headers=ORIGIN) as websocket:
        websocket.send_json({"type": "auth", "ticket": _ticket(client, token)})
        assert websocket.receive_json()["type"] == "ready"
        if isinstance(frame, bytes):
            websocket.send_bytes(frame)
        else:
            websocket.send_text(frame)
        with pytest.raises(WebSocketDisconnect) as closed:
            websocket.receive_json()
    assert closed.value.code == 1008
