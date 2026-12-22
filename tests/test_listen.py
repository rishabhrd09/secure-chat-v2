"""The live side of ``listen``, over real sockets against a real server process thread."""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, replace
from types import SimpleNamespace

import pytest
import uvicorn
from fastapi import FastAPI
from starlette.responses import RedirectResponse
from starlette.routing import WebSocketRoute
from starlette.websockets import WebSocket

from secure_chat_foundation.api.app import create_app, uvicorn_options
from secure_chat_foundation.client import cli, listen
from secure_chat_foundation.client.api_client import RelayClient
from secure_chat_foundation.client.store import LocalState, StateBusy, StateFile

from relay_helpers import PASSPHRASE


@dataclass
class LiveRelay:
    app: FastAPI
    server: uvicorn.Server
    loop: asyncio.AbstractEventLoop
    url: str

    def hang_up(self, device_id: str) -> None:
        """Close the device's sockets, as a restart would."""
        closing = self.app.state.connections.close_device(device_id, reason="restarting \x1b[2J")
        asyncio.run_coroutine_threadsafe(closing, self.loop).result(timeout=5)


@pytest.fixture
def live_relay(make_settings) -> Iterator[LiveRelay]:
    settings = make_settings(port=1)
    app = create_app(settings)
    options = {**uvicorn_options(settings), "port": 0, "log_config": None}
    server = uvicorn.Server(uvicorn.Config(app, **options))
    loops: list[asyncio.AbstractEventLoop] = []

    async def serve() -> None:
        loops.append(asyncio.get_running_loop())
        await server.serve()

    thread = threading.Thread(target=lambda: asyncio.run(serve()))
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.01)
    port = server.servers[0].sockets[0].getsockname()[1]
    url = f"http://127.0.0.1:{port}"
    # The relay accepts sockets from its own origin only, and the port is known just now.
    app.state.settings = replace(settings, allowed_origins=(url,))
    try:
        yield LiveRelay(app, server, loops[0], url)
    finally:
        server.should_exit = True
        thread.join(timeout=10)


@dataclass
class Person:
    state: LocalState
    store: StateFile

    def send(self, peer: str, text: str) -> None:
        cli.send_message(self.state, self.store, peer, text)

    def client(self) -> RelayClient:
        return cli.relay_for(self.state)


@pytest.fixture
def two_people(live_relay, tmp_path, fast_kdf) -> tuple[Person, Person]:
    people = []
    for name in ("alice-device", "bob-device"):
        store = StateFile(tmp_path / f"{name}.json", PASSPHRASE, kdf=fast_kdf)
        state = store.create(name)
        cli.register(state, store, live_relay.url)
        people.append(Person(state, store))
    return people[0], people[1]


class _Done(Exception):
    """Ends the endless loop."""


def _allow_pauses(monkeypatch, count: int) -> list[int]:
    """Record the pauses before new attempts. One more than ``count`` is a failure, or a
    broken ``listen`` would try forever instead of failing its test."""
    pauses: list[int] = []

    async def pause(seconds: int) -> None:
        pauses.append(seconds)
        if len(pauses) > count:
            pytest.fail(f"listen had to try again {len(pauses)} times")

    # For this module only: the relay runs in the same process and sleeps, too.
    monkeypatch.setattr(listen, "asyncio", SimpleNamespace(**{**vars(asyncio), "sleep": pause}))
    return pauses


def _received(person: Person) -> list[str]:
    return [text for _sender, text in cli.sync_messages(person.state, person.store).delivered]


def test_messages_appear_as_they_are_sent(two_people, monkeypatch):
    alice, bob = two_people
    alice.send("bob-device", "waiting")
    _allow_pauses(monkeypatch, 0)
    later = threading.Timer(0.5, alice.send, ("bob-device", "last"))
    syncs: list[list[str]] = []

    def sync() -> None:
        syncs.append(_received(bob))
        if len(syncs) == 1:
            for index in range(3):
                alice.send("bob-device", f"live {index}")
            threading.Event().wait(0.2)  # all three hints are here now
            later.start()
        elif len(syncs) == 3:
            raise _Done

    with pytest.raises(_Done):
        listen.listen(bob.client(), sync)
    # One sync for the three hints that came together, not one each.
    assert syncs == [["waiting"], ["live 0", "live 1", "live 2"], ["last"]]


def test_a_lost_connection_is_opened_again(live_relay, two_people, monkeypatch, capsys):
    alice, bob = two_people
    pauses = _allow_pauses(monkeypatch, 2)
    syncs: list[list[str]] = []

    def sync() -> None:
        syncs.append(_received(bob))
        if len(syncs) == 3:
            raise _Done
        live_relay.hang_up("bob-device")
        alice.send("bob-device", f"sent during gap {len(syncs)}")

    with pytest.raises(_Done):
        listen.listen(bob.client(), sync)
    assert syncs == [[], ["sent during gap 1"], ["sent during gap 2"]]
    assert pauses == [1]
    shown = capsys.readouterr().err
    # The relay chose the words, so they must not reach the terminal unescaped.
    assert "restarting" in shown and "\x1b" not in shown


def test_retries_slow_down_and_a_busy_state_file_is_only_a_delay(two_people, monkeypatch, capsys):
    _alice, bob = two_people
    pauses = _allow_pauses(monkeypatch, 6)
    nowhere = RelayClient("http://127.0.0.1:9", "token")
    with pytest.raises(pytest.fail.Exception, match="try again 7 times"):
        listen.listen(nowhere, nowhere.websocket_ticket)
    assert pauses == [1, 2, 5, 10, 30, 30, 30]
    # A night without a connection must not scroll the messages away.
    assert capsys.readouterr().err.count("interrupted") == 5

    pauses = _allow_pauses(monkeypatch, 1)
    calls: list[int] = []

    def busy_once() -> None:
        calls.append(1)
        if len(calls) == 1:
            raise StateBusy("another command is using the state file")
        raise _Done

    with pytest.raises(_Done):
        listen.listen(bob.client(), busy_once)
    assert pauses == [1]


@pytest.mark.parametrize(
    ("blocked_by", "shown"), [("the network", "cannot reach the relay"), ("the relay", "HTTP 403")]
)
def test_messages_arrive_even_where_the_live_connection_is_blocked(
    live_relay, two_people, monkeypatch, capsys, blocked_by, shown
):
    alice, bob = two_people
    if blocked_by == "the relay":
        state = live_relay.app.state
        state.settings = replace(state.settings, allowed_origins=("https://chat.example.org",))
    else:

        async def refused(*_args, **_kwargs):
            raise ConnectionRefusedError(61, "Connection refused")

        monkeypatch.setattr(listen, "_Connect", refused)
    _allow_pauses(monkeypatch, 2)
    syncs: list[list[str]] = []

    def sync() -> None:
        syncs.append(_received(bob))
        if len(syncs) == 2:
            raise _Done
        alice.send("bob-device", "second")

    alice.send("bob-device", "first")
    with pytest.raises(_Done):
        listen.listen(bob.client(), sync)
    assert syncs == [["first"], ["second"]]
    assert shown in capsys.readouterr().err


def test_a_relay_that_accepts_the_socket_but_never_answers_is_left(
    live_relay, two_people, monkeypatch, capsys
):
    async def silent(websocket: WebSocket) -> None:
        await websocket.accept()
        await websocket.receive()  # the auth frame
        await websocket.receive()  # the client hangs up

    live_relay.app.router.routes.insert(0, WebSocketRoute("/v1/ws", silent))
    monkeypatch.setattr(listen, "REQUEST_TIMEOUT_SECONDS", 0.1)
    _allow_pauses(monkeypatch, 1)
    _alice, bob = two_people

    def sync() -> None:
        raise _Done  # the second attempt starts with this

    with pytest.raises(_Done):
        listen.listen(bob.client(), sync)
    assert "the relay did not answer; next try in 1 s" in capsys.readouterr().err


def test_a_relay_cannot_send_its_users_elsewhere(live_relay, two_people, monkeypatch, capsys):
    visits: list[str] = []

    async def redirect(websocket: WebSocket) -> None:
        await websocket.send_denial_response(RedirectResponse("/elsewhere", status_code=302))

    async def elsewhere(websocket: WebSocket) -> None:
        visits.append(websocket.url.path)
        await websocket.accept()

    live_relay.app.router.routes[:0] = [
        WebSocketRoute("/v1/ws", redirect),
        WebSocketRoute("/elsewhere", elsewhere),
    ]
    _allow_pauses(monkeypatch, 1)
    _alice, bob = two_people

    def sync() -> None:
        raise _Done

    with pytest.raises(_Done):
        listen.listen(bob.client(), sync)
    assert visits == []
    assert "HTTP 302" in capsys.readouterr().err


def test_one_thread_does_all_the_work_on_the_socket(two_people):
    """Two threads on one TLS connection break OpenSSL's rules. The library's threaded client
    does that: it lost about 3 requests in 1,000, and now and then Python crashed."""

    def threads() -> set[threading.Thread]:
        # Without those in which the relay does its database work.
        return {thread for thread in threading.enumerate() if "AnyIO" not in thread.name}

    _alice, bob = two_people
    before = threads()
    during: set[threading.Thread] = set()

    def sync() -> None:
        during.update(threads())
        raise _Done

    with pytest.raises(_Done):
        listen.listen(bob.client(), sync)
    assert during == before


def test_a_revoked_device_stops_listening(live_relay, two_people, monkeypatch):
    _alice, bob = two_people
    _allow_pauses(monkeypatch, 2)

    def sync() -> None:
        # From another terminal, or by the operator: the relay closes the socket.
        RelayClient(live_relay.url, bob.state.bearer_token).revoke_self("compromised")

    with pytest.raises(RuntimeError, match="no longer accepts this device"):
        listen.listen(bob.client(), sync)


@pytest.mark.parametrize(
    ("server_url", "address", "origin", "secure"),
    [
        (
            "https://Chat.Example.org:443",
            "wss://chat.example.org/v1/ws",
            "https://chat.example.org",
            True,
        ),
        ("http://localhost:8000", "ws://localhost:8000/v1/ws", "http://localhost:8000", False),
    ],
)
def test_the_socket_uses_the_registered_address(monkeypatch, server_url, address, origin, secure):
    seen = {}

    async def connect(uri, **options):
        seen.update(options, uri=uri)

    monkeypatch.setattr(listen, "_Connect", connect)
    asyncio.run(listen._open_socket(server_url))
    assert (seen["uri"], seen["origin"]) == (address, origin)
    assert (seen["ssl"] is not None) is secure  # certificates are always checked over TLS
