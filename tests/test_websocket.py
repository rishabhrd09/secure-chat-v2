"""WebSocket notifications: the ticket travels in the first frame, never in the URL.

v1 accepted ``/v1/ws?ticket=...``, so single-use tickets could end up in proxy
logs, access logs and browser history.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from contextlib import ExitStack, suppress

import httpx
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
from websockets.exceptions import ConnectionClosed, InvalidStatus
from websockets.sync.client import connect

from secure_chat_foundation.api import tickets
from secure_chat_foundation.api.app import create_app
from secure_chat_foundation.api.websockets import MAX_SOCKETS_PER_DEVICE
from secure_chat_foundation.crypto.identity import IdentityKeyPair
from secure_chat_foundation.crypto.session import SessionState

from relay_helpers import ORIGIN, register


@pytest.fixture
def client(make_settings):
    settings = make_settings(rate_limit_requests=1000, websocket_auth_timeout_seconds=0.3)
    with TestClient(create_app(settings)) as test_client:
        yield test_client


def _ticket(client: TestClient, token: str) -> str:
    response = client.post("/v1/ws-ticket", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200, response.text
    return str(response.json()["ticket"])


def test_ticket_in_the_url_is_refused(client: TestClient):
    token = register(client, IdentityKeyPair.generate("alice-device"))
    ticket = _ticket(client, token)
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(f"/v1/ws?ticket={ticket}", headers=ORIGIN) as websocket:
            websocket.receive_json()
    # The URL is in somebody's log by now, so the ticket no longer works anywhere.
    with client.websocket_connect("/v1/ws", headers=ORIGIN) as websocket:
        websocket.send_json({"type": "auth", "ticket": ticket})
        with pytest.raises(WebSocketDisconnect) as closed:
            websocket.receive_json()
    assert closed.value.reason == "invalid or expired ticket"


def test_the_running_relay_logs_no_ticket(tmp_path):
    # uvicorn logs the URL of every socket, so this needs the real server, not TestClient.
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    command = "from secure_chat_foundation.api.app import main; main()"
    settings = {
        "SECURE_CHAT_PORT": str(port),
        "SECURE_CHAT_DATABASE_URL": f"sqlite:///{tmp_path / 'relay.db'}",
        "SECURE_CHAT_ALLOWED_ORIGINS": "https://chat.test",
    }
    relay = subprocess.Popen(  # noqa: S603 - a fixed command
        [sys.executable, "-c", command],
        env={**os.environ, **settings},
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        for _ in range(100):
            with suppress(httpx.HTTPError):
                httpx.get(f"http://127.0.0.1:{port}/healthz")
                break
            time.sleep(0.1)
        with pytest.raises(InvalidStatus, match="403"):
            connect(f"ws://127.0.0.1:{port}/v1/ws?ticket=secret-ticket", origin="https://chat.test")
        with connect(f"ws://127.0.0.1:{port}/v1/ws", origin="https://chat.test") as opened:
            opened.send('{"type": "auth", "ticket": "another-secret"}')
            with pytest.raises(ConnectionClosed):
                opened.recv(timeout=5)
    finally:
        relay.terminate()
        log, _ = relay.communicate(timeout=10)
    assert "ticket_in_url" in log and "ticket_invalid" in log  # the relay's own lines
    assert "secret" not in log and "?ticket" not in log


def test_first_frame_authentication_then_ping(client: TestClient):
    token = register(client, IdentityKeyPair.generate("alice-device"))
    with client.websocket_connect("/v1/ws", headers=ORIGIN) as websocket:
        websocket.send_json({"type": "auth", "ticket": _ticket(client, token)})
        assert websocket.receive_json() == {"type": "ready", "device_id": "alice-device"}
        websocket.send_json({"type": "ping"})
        assert websocket.receive_json() == {"type": "pong"}


def test_ticket_is_single_use(client: TestClient):
    token = register(client, IdentityKeyPair.generate("alice-device"))
    ticket = _ticket(client, token)
    with client.websocket_connect("/v1/ws", headers=ORIGIN) as websocket:
        websocket.send_json({"type": "auth", "ticket": ticket})
        websocket.receive_json()
    with client.websocket_connect("/v1/ws", headers=ORIGIN) as websocket:
        websocket.send_json({"type": "auth", "ticket": ticket})
        with pytest.raises(WebSocketDisconnect) as closed:
            websocket.receive_json()
    assert closed.value.code == 1008


def test_a_ticket_expires(client: TestClient, monkeypatch):
    token = register(client, IdentityKeyPair.generate("alice-device"))
    ticket = _ticket(client, token)

    class AMinuteLater:
        monotonic = staticmethod(lambda: time.monotonic() + 61)

    monkeypatch.setattr(tickets, "time", AMinuteLater)
    assert client.app.state.tickets.consume(ticket) is None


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
    alice_token = register(client, alice)
    bob_token = register(client, bob)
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
    token = register(client, IdentityKeyPair.generate("alice-device"))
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
    token = register(client, IdentityKeyPair.generate("alice-device"))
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


def test_an_unknown_action_closes_the_socket(client: TestClient):
    token = register(client, IdentityKeyPair.generate("alice-device"))
    with client.websocket_connect("/v1/ws", headers=ORIGIN) as websocket:
        websocket.send_json({"type": "auth", "ticket": _ticket(client, token)})
        assert websocket.receive_json()["type"] == "ready"
        websocket.send_json({"type": "subscribe", "device_id": "bob-device"})
        with pytest.raises(WebSocketDisconnect) as closed:
            websocket.receive_json()
    assert (closed.value.code, closed.value.reason) == (1008, "unsupported action")
