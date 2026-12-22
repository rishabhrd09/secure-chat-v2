"""``secure-chat-client listen``: show messages as they arrive."""

from __future__ import annotations

import json
import sys
import time
from collections.abc import Callable
from contextlib import suppress

import httpx
from websockets.exceptions import WebSocketException
from websockets.sync.client import ClientConnection, connect
from websockets.typing import Origin

from .api_client import REQUEST_TIMEOUT_SECONDS, RelayClient, RelayUnavailable
from .store import StateBusy
from .terminal import printable

# Seconds before each new attempt; the last one repeats.
RETRY_DELAYS = (1, 2, 5, 10, 30)
# The relay only sends short hints; refuse anything larger before it is buffered.
MAX_FRAME_BYTES = 4096


def listen(relay: RelayClient, sync: Callable[[], None]) -> None:
    """Call ``sync`` now, and again whenever the relay says that something arrived.

    The socket carries hints only. Messages always come through ``sync``, which verifies,
    shows and acknowledges them. A lost connection is opened again, and the sync that
    follows picks up whatever arrived in between. Runs until it is interrupted.
    """
    failures = 0
    while True:
        try:
            if failures:
                sync()  # some networks block WebSockets: messages then arrive at every attempt
            ticket = relay.websocket_ticket()
            with _connect(relay.server_url) as socket:
                # In the first frame, never in the URL, where it would end up in logs.
                socket.send(json.dumps({"type": "auth", "ticket": ticket}))
                socket.recv(timeout=REQUEST_TIMEOUT_SECONDS)  # "ready", or the relay hangs up
                failures = 0
                sync()
                while True:
                    _wait_for_hint(socket)
                    sync()
        except (RelayUnavailable, StateBusy, WebSocketException, TimeoutError) as exc:
            delay = RETRY_DELAYS[min(failures, len(RETRY_DELAYS) - 1)]
            failures += 1
            if failures <= len(RETRY_DELAYS):  # after that it keeps trying without a word
                print(f"interrupted: {printable(str(exc))}; next try in {delay} s", file=sys.stderr)
            time.sleep(delay)


def _connect(server_url: str) -> ClientConnection:
    url = httpx.URL(server_url)
    host = url.netloc.decode("ascii")
    secure = url.scheme == "https"
    try:
        return connect(
            f"{'wss' if secure else 'ws'}://{host}/v1/ws",
            # The relay accepts sockets only from its own origin, which stops other websites.
            origin=Origin(f"{url.scheme}://{host}"),
            # The same trust settings as every other request, SSL_CERT_FILE included.
            ssl=httpx.create_ssl_context() if secure else None,
            max_size=MAX_FRAME_BYTES,
        )
    except OSError as exc:  # no connection, a timeout, or a certificate that does not verify
        raise RelayUnavailable(f"cannot reach the relay at {server_url}: {exc}") from exc


def _wait_for_hint(socket: ClientConnection) -> None:
    """Return once a hint has arrived, and drop those that came with it: one sync gets all."""
    arrived = False
    while not arrived:
        # In short waits, because Ctrl-C cannot end a long one on Windows.
        with suppress(TimeoutError):
            socket.recv(timeout=1)
            arrived = True
    with suppress(TimeoutError):
        while True:
            socket.recv(timeout=0)
