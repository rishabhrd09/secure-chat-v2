"""``secure-chat-client listen``: show messages as they arrive."""

from __future__ import annotations

import asyncio
import json
import sys
from collections.abc import Callable
from contextlib import suppress

import httpx

# Not websockets.sync: it reads in one thread and writes in another, which OpenSSL forbids
# on one TLS connection. Requests got lost, and now and then Python crashed.
from websockets.asyncio.client import ClientConnection, connect
from websockets.exceptions import WebSocketException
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
    asyncio.run(_listen(relay, sync))


async def _listen(relay: RelayClient, sync: Callable[[], None]) -> None:
    # Requests to the relay block, but this event loop has nothing else to do.
    failures = 0
    while True:
        try:
            if failures:
                sync()  # some networks block WebSockets: messages then arrive at every attempt
            ticket = relay.websocket_ticket()
            async with await _open_socket(relay.server_url) as socket:
                # In the first frame, never in the URL, where it would end up in logs.
                await socket.send(json.dumps({"type": "auth", "ticket": ticket}))
                async with asyncio.timeout(REQUEST_TIMEOUT_SECONDS):
                    await socket.recv()  # "ready", or the relay hangs up
                failures = 0
                sync()
                while True:
                    await _wait_for_hint(socket)
                    sync()
        except (RelayUnavailable, StateBusy, WebSocketException, TimeoutError) as exc:
            reason = printable(str(exc) or "the relay did not answer")
            delay = RETRY_DELAYS[min(failures, len(RETRY_DELAYS) - 1)]
            failures += 1
            if failures <= len(RETRY_DELAYS):  # after that it keeps trying without a word
                print(f"interrupted: {reason}; next try in {delay} s", file=sys.stderr)
            await asyncio.sleep(delay)


class _Connect(connect):
    """Follows no redirects, so that a relay cannot send its users to other addresses."""

    def process_redirect(self, exc: Exception) -> Exception | str:
        return exc


async def _open_socket(server_url: str) -> ClientConnection:
    url = httpx.URL(server_url)
    host = url.netloc.decode("ascii")
    secure = url.scheme == "https"
    try:
        return await _Connect(
            f"{'wss' if secure else 'ws'}://{host}/v1/ws",
            # The relay accepts sockets only from its own origin, which stops other websites.
            origin=Origin(f"{url.scheme}://{host}"),
            # The same trust settings as every other request, SSL_CERT_FILE included.
            ssl=httpx.create_ssl_context() if secure else None,
            max_size=MAX_FRAME_BYTES,
        )
    except OSError as exc:  # no connection, a timeout, or a certificate that does not verify
        raise RelayUnavailable(f"cannot reach the relay at {server_url}: {exc}") from exc


async def _wait_for_hint(socket: ClientConnection) -> None:
    """Return once a hint has arrived, and drop those that came with it: one sync gets all."""
    await socket.recv()
    with suppress(TimeoutError):
        async with asyncio.timeout(0):
            while True:
                await socket.recv()
