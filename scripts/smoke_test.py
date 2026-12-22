#!/usr/bin/env python3
"""End-to-end checks against a running relay, over the real network.

    SECURE_CHAT_INVITE_TOKEN=... python scripts/smoke_test.py --url https://chat.example.org

The invite token comes from SECURE_CHAT_INVITE_TOKEN or --invite-token-file.
To trust a private CA (the local rehearsal), set SSL_CERT_FILE.

Every endpoint is exercised, with its main success and error responses: the
transport and edge, registration, the key directory, messaging (REST and
WebSocket), acknowledgements, revocation. Real CLI code exchanges an
end-to-end encrypted message. Three throwaway devices are registered and all
are revoked by the end, so it is safe to run against production; it uses 8 of
the 10 registrations a client IP may make per minute, and waits if it hits
the limit. Exit status 0 means every check passed. It never prints secrets.

With --request-timeout 30 it also waits to see that Caddy cuts off a request
that never ends and an answer that nobody reads, and leaves an idle WebSocket
alone (about 40 s more).
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import io
import json
import os
import secrets
import socket
import ssl
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from websockets.asyncio.client import ClientConnection, connect
from websockets.exceptions import ConnectionClosed, InvalidStatus
from websockets.typing import Origin

from secure_chat_foundation.client import cli
from secure_chat_foundation.client.listen import listen
from secure_chat_foundation.client.store import KdfParams, LocalState, StateFile
from secure_chat_foundation.crypto.identity import IdentityKeyPair
from secure_chat_foundation.crypto.session import SessionState
from secure_chat_foundation.wire import INVITE_TOKEN_HEADER

# Throwaway devices; the weakest KDF the store accepts keeps the run quick.
SMOKE_KDF = KdfParams(time_cost=1, memory_cost_kib=8 * 1024, parallelism=1)
# The relay allows 128 KiB of ciphertext; this is just over, but under the edge's body limit.
OVERSIZED_CIPHERTEXT = 129 * 1024


class Checks:
    def __init__(self) -> None:
        self.passed = 0
        self.failures = 0

    def check(self, name: str, condition: bool, detail: str = "") -> None:
        mark = "PASS" if condition else "FAIL"
        if condition:
            self.passed += 1
        else:
            self.failures += 1
        print(f"  [{mark}] {name}" + (f" ({detail})" if detail else ""))

    def status(self, name: str, response: httpx.Response, expected: int) -> None:
        self.check(name, response.status_code == expected, str(response.status_code))

    def attempt(self, name: str, action: Callable[[], str | None]) -> None:
        try:
            detail = action()
        except Exception as exc:  # report every failure, then keep going
            self.check(name, False, f"{type(exc).__name__}: {exc}")
        else:
            self.check(name, True, detail or "")


def tls_context() -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=os.environ.get("SSL_CERT_FILE"))
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    return context


def tls_handshake(host: str, port: int, context: ssl.SSLContext) -> str:
    with socket.create_connection((host, port), timeout=10) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            cipher = tls.cipher()
            return f"{tls.version()} {cipher[0] if cipher else ''}"


def tls_1_2_refused(host: str, port: int) -> tuple[bool, str]:
    """Pass only on the server's own alert; any other failure proves nothing."""
    context = tls_context()
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
    try:
        return False, tls_handshake(host, port, context)
    except OSError as exc:
        return "alert protocol version" in str(exc), str(exc)


@contextlib.contextmanager
def quiet() -> Iterator[None]:
    """The CLI functions print progress; keep the report readable."""
    with contextlib.redirect_stdout(io.StringIO()):
        yield


def bearer(token: str | None) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def wait_out_rate_limit(response: httpx.Response) -> bool:
    """On 429, sleep for Retry-After (at most a minute) and report that a retry is due."""
    if response.status_code != 429:
        return False
    wait = min(int(response.headers.get("retry-after", "60")), 65) + 1
    print(f"  (rate limited; waiting {wait} s, as Retry-After asks)")
    time.sleep(wait)
    return True


def register_raw(http: httpx.Client, base: str, **kwargs: Any) -> httpx.Response:
    response = http.post(f"{base}/v1/devices/register", **kwargs)
    if wait_out_rate_limit(response):
        response = http.post(f"{base}/v1/devices/register", **kwargs)
    return response


@dataclass
class Socket:
    """One step at a time on a WebSocket, with the library's asyncio client underneath.

    Its threaded client has such calls already, but it uses one TLS connection from two
    threads. OpenSSL forbids that: about 3 requests in 1,000 were never sent.
    """

    runner: asyncio.Runner
    connection: ClientConnection

    def send(self, text: str) -> None:
        self.runner.run(self.connection.send(text))

    def recv(self, timeout: float) -> str | bytes:
        return self.runner.run(asyncio.wait_for(self.connection.recv(), timeout))


@contextlib.contextmanager
def open_websocket(url: str, origin: Origin) -> Iterator[Socket]:
    async def opened() -> ClientConnection:
        return await connect(url, origin=origin, ssl=tls_context())

    with asyncio.Runner() as runner:
        connection = runner.run(opened())
        try:
            yield Socket(runner, connection)
        finally:
            runner.run(connection.close())


def refused_before_upgrade(url: str, *, origin: Origin) -> tuple[bool, str]:
    """Pass only on an HTTP 403 to the upgrade itself.

    Any close after the upgrade proves nothing: the relay closes every socket
    that does not authenticate within its timeout.
    """
    try:
        with open_websocket(url, origin):
            return False, "upgrade accepted"
    except InvalidStatus as exc:
        return exc.response.status_code == 403, f"HTTP {exc.response.status_code}"


def closed_by_policy(websocket: Socket, *, wait: float = 10) -> tuple[bool, str]:
    """True when the relay closes the socket with 1008 (policy violation)."""
    try:
        frame = websocket.recv(timeout=wait)
    except ConnectionClosed as exc:
        code = exc.rcvd.code if exc.rcvd else None
        reason = exc.rcvd.reason if exc.rcvd else ""
        return code == 1008, f"{code} {reason}".strip()
    except TimeoutError:
        return False, "still open"
    return False, f"unexpected frame {str(frame)[:60]}"


@dataclass
class Relay:
    """The relay under test, reached the way any client reaches it."""

    base: str
    ws_url: str
    origin: Origin
    invite: str
    http: httpx.Client

    def ticket_for(self, token: str | None) -> str:
        response = self.http.post(f"{self.base}/v1/ws-ticket", headers=bearer(token))
        return str(response.json()["ticket"])

    def connect(self) -> contextlib.AbstractContextManager[Socket]:
        return open_websocket(self.ws_url, self.origin)

    @contextlib.contextmanager
    def open_socket(self, token: str | None) -> Iterator[Socket]:
        """A socket that has sent its auth frame; the caller reads the reply."""
        with self.connect() as websocket:
            websocket.send(json.dumps({"type": "auth", "ticket": self.ticket_for(token)}))
            yield websocket


@dataclass
class Devices:
    """Throwaway devices. Alice and Bob run the real CLI code; Carol is registered with
    raw requests and revoked early; the ghost is never registered."""

    suffix: str
    alice: LocalState
    alice_store: StateFile
    bob: LocalState
    bob_store: StateFile
    carol: IdentityKeyPair
    ghost: IdentityKeyPair
    carol_token: str = ""

    @classmethod
    def create(cls, directory: Path) -> Devices:
        suffix = secrets.token_hex(4)
        passphrase = secrets.token_urlsafe(24)
        alice_store, bob_store = (
            StateFile(directory / f"{name}.json", passphrase, kdf=SMOKE_KDF)
            for name in ("alice", "bob")
        )
        return cls(
            suffix=suffix,
            alice=alice_store.create(f"smoke-{suffix}-alice"),
            alice_store=alice_store,
            bob=bob_store.create(f"smoke-{suffix}-bob"),
            bob_store=bob_store,
            carol=IdentityKeyPair.generate(f"smoke-{suffix}-carol"),
            ghost=IdentityKeyPair.generate(f"smoke-{suffix}-ghost"),
        )


def check_transport(checks: Checks, host: str, port: int) -> None:
    print("Transport")
    checks.attempt("TLS 1.3 handshake", lambda: tls_handshake(host, port, tls_context()))
    checks.check("TLS 1.2 is refused", *tls_1_2_refused(host, port))
    if port == 443:
        redirect = httpx.get(f"http://{host}/healthz", follow_redirects=False, timeout=15)
        checks.check(
            "plain HTTP redirects to HTTPS",
            redirect.status_code in (301, 308)
            and redirect.headers.get("location", "").startswith("https://"),
            str(redirect.status_code),
        )


def check_edge(checks: Checks, relay: Relay) -> None:
    print("Edge")
    http, base = relay.http, relay.base
    health = http.get(f"{base}/healthz")
    checks.check("GET /healthz", health.json() == {"status": "ok"}, str(health.status_code))
    ready = http.get(f"{base}/readyz")
    checks.check("GET /readyz", ready.json() == {"status": "ready"}, str(ready.status_code))
    hsts = health.headers.get("strict-transport-security", "")
    checks.check("HSTS for a year", "max-age=31536000" in hsts, hsts)
    checks.check("nosniff", health.headers.get("x-content-type-options") == "nosniff")
    checks.check("responses are not cached", health.headers.get("cache-control") == "no-store")
    checks.check("no Server header", "server" not in health.headers)
    checks.check("request ID echoed", bool(health.headers.get("x-request-id")))
    for path in ("/docs", "/openapi.json"):
        checks.status(f"{path} is not exposed", http.get(f"{base}{path}"), 404)
    unknown = http.get(f"{base}/v1/no-such-endpoint")
    checks.check(
        "unknown path is 404, still with security headers",
        unknown.status_code == 404
        and "max-age" in unknown.headers.get("strict-transport-security", ""),
        str(unknown.status_code),
    )
    checks.status("wrong method is 405", http.get(f"{base}/v1/messages"), 405)
    checks.status(
        "a 300 KB body is refused",
        http.post(
            f"{base}/v1/devices/register",
            content=b"x" * 300_000,
            headers={"content-type": "application/json"},
        ),
        413,
    )


def check_registration(checks: Checks, relay: Relay, devices: Devices) -> bool:
    """False when Alice and Bob could not register: nothing after this can run."""
    print("Registration (POST /v1/devices/register)")
    http, base, invite = relay.http, relay.base, relay.invite
    alice, bob = devices.alice, devices.bob
    alice_bundle = alice.identity.public_bundle().as_dict()
    checks.status("no invite token is 403", register_raw(http, base, json=alice_bundle), 403)
    checks.status(
        "wrong invite token is 403",
        register_raw(http, base, json=alice_bundle, headers={INVITE_TOKEN_HEADER: "wrong"}),
        403,
    )
    checks.status(
        "malformed JSON without an invite is 403, not a parser error",
        register_raw(
            http, base, content=b'{"device_id": ', headers={"content-type": "application/json"}
        ),
        403,
    )
    checks.status(
        "malformed JSON with the invite is 422",
        register_raw(
            http,
            base,
            content=b'{"device_id": ',
            headers={"content-type": "application/json", INVITE_TOKEN_HEADER: invite},
        ),
        422,
    )

    def register_cli_devices() -> str:
        with quiet():
            cli.register(alice, devices.alice_store, base, invite_token=invite, http=http)
            cli.register(bob, devices.bob_store, base, invite_token=invite, http=http)
        return f"{alice.identity.device_id}, {bob.identity.device_id}"

    checks.attempt("two devices register through the CLI", register_cli_devices)
    if not (alice.bearer_token and bob.bearer_token):
        return False
    carol_registered = register_raw(
        http,
        base,
        json=devices.carol.public_bundle().as_dict(),
        headers={INVITE_TOKEN_HEADER: invite},
    )
    checks.status("a third device registers", carol_registered, 201)
    devices.carol_token = str(carol_registered.json().get("bearer_token"))
    checks.status(
        "an existing device ID is 409",
        register_raw(http, base, json=alice_bundle, headers={INVITE_TOKEN_HEADER: invite}),
        409,
    )
    return True


def check_key_directory(checks: Checks, relay: Relay, devices: Devices) -> None:
    """Bundle lookups, then Carol revokes herself and loses everything she held."""
    print("Key directory (GET /v1/devices/{id}/bundle)")
    http, base = relay.http, relay.base
    alice_auth = bearer(devices.alice.bearer_token)
    bob = devices.bob.identity
    bob_url = f"{base}/v1/devices/{bob.device_id}/bundle"
    checks.status("without a device token is 401", http.get(bob_url), 401)
    bundle = http.get(bob_url, headers=alice_auth)
    checks.check(
        "a member reads another member's bundle",
        bundle.status_code == 200 and bundle.json() == bob.public_bundle().as_dict(),
        str(bundle.status_code),
    )
    checks.status(
        "an unknown device is 404",
        http.get(f"{base}/v1/devices/{devices.ghost.device_id}/bundle", headers=alice_auth),
        404,
    )
    carol_ticket = relay.ticket_for(devices.carol_token)
    revoked = http.post(
        f"{base}/v1/devices/me/revoke",
        headers=bearer(devices.carol_token),
        json={"reason": "retired"},
    )
    checks.check(
        "POST /v1/devices/me/revoke",
        revoked.status_code == 200 and revoked.json().get("revoked") is True,
        str(revoked.status_code),
    )
    checks.status(
        "a revoked device's bundle is 410",
        http.get(f"{base}/v1/devices/{devices.carol.device_id}/bundle", headers=alice_auth),
        410,
    )
    with relay.connect() as websocket:
        websocket.send(json.dumps({"type": "auth", "ticket": carol_ticket}))
        checks.check(
            "a ticket issued before revocation opens no socket", *closed_by_policy(websocket)
        )
    checks.status(
        "a revoked device's token is 401",
        http.get(f"{base}/v1/messages/inbox", headers=bearer(devices.carol_token)),
        401,
    )


def check_messaging(checks: Checks, relay: Relay, devices: Devices) -> None:
    print("Messaging (WSS /v1/ws, POST /v1/messages, GET inbox, POST ack)")
    text = f"smoke test {devices.suffix}"
    hinted_id = check_live_delivery(checks, relay, devices, text)
    posted_id = check_sending_rules(checks, relay, devices)
    check_inbox_and_acks(checks, relay, devices, text=text, ids=(hinted_id, posted_id))
    check_listen(checks, relay, devices, text=f"live {devices.suffix}")


def ticket_in_url_is_worthless(relay: Relay, token: str | None) -> tuple[bool, str]:
    """It opens nothing, and nobody who finds the URL in a log can use the ticket either."""
    ticket = relay.ticket_for(token)
    refused, detail = refused_before_upgrade(f"{relay.ws_url}?ticket={ticket}", origin=relay.origin)
    if not refused:
        return refused, detail
    with relay.connect() as websocket:
        websocket.send(json.dumps({"type": "auth", "ticket": ticket}))
        return closed_by_policy(websocket)


def check_live_delivery(checks: Checks, relay: Relay, devices: Devices, text: str) -> Any:
    """WebSocket refusals, a refused send, then a message sent while Bob listens.

    Returns that message's relay ID, from the hint Bob's socket received.
    """
    alice, bob = devices.alice, devices.bob
    checks.check(
        "WebSocket with a foreign Origin is refused",
        *refused_before_upgrade(relay.ws_url, origin=Origin("https://evil.example")),
    )
    checks.check(
        "WebSocket ticket in the URL is refused and used up",
        *ticket_in_url_is_worthless(relay, bob.bearer_token),
    )

    def refused_and_dropped() -> str:
        try:
            with quiet():
                cli.send_message(
                    alice,
                    devices.alice_store,
                    bob.identity.device_id,
                    "x" * (130 * 1024),
                    http=relay.http,
                )
        except RuntimeError as exc:
            if "413" not in str(exc):
                raise
            if alice.outbox:
                raise AssertionError("the refused message is still queued") from exc
            return "413, dropped from the outbox"
        raise AssertionError("a 130 KiB message was accepted")

    checks.attempt("a message the relay refuses is dropped, not retried", refused_and_dropped)
    hint: dict[str, Any] = {}
    with relay.open_socket(bob.bearer_token) as websocket:
        checks.check(
            "POST /v1/ws-ticket, then first-frame auth",
            json.loads(websocket.recv(timeout=10)).get("type") == "ready",
        )
        websocket.send(json.dumps({"type": "ping"}))
        checks.check("ping, pong", json.loads(websocket.recv(timeout=10)) == {"type": "pong"})
        with quiet():
            cli.send_message(
                alice, devices.alice_store, bob.identity.device_id, text, http=relay.http
            )
        hint = json.loads(websocket.recv(timeout=10))
        checks.check("message_available hint", hint.get("type") == "message_available")
    return hint.get("message_id")


def check_sending_rules(checks: Checks, relay: Relay, devices: Devices) -> Any:
    """Each refusal of POST /v1/messages, then idempotency. Returns the accepted ID."""
    alice, bob = devices.alice.identity, devices.bob.identity
    alice_auth = bearer(devices.alice.bearer_token)

    def envelope(sender: IdentityKeyPair, recipient: IdentityKeyPair) -> dict[str, Any]:
        session = SessionState.initiate(sender, recipient.public_bundle())
        return session.encrypt(b"raw envelope").as_dict()

    def post(body: dict[str, Any]) -> httpx.Response:
        return relay.http.post(f"{relay.base}/v1/messages", headers=alice_auth, json=body)

    to_self = {**envelope(alice, bob), "recipient_device_id": alice.device_id}
    checks.status("sending to yourself is 422", post(to_self), 422)
    checks.status("sending to an unknown device is 404", post(envelope(alice, devices.ghost)), 404)
    checks.status("sending to a revoked device is 410", post(envelope(alice, devices.carol)), 410)
    checks.status("sending as another device is 403", post(envelope(bob, alice)), 403)
    oversized = envelope(alice, bob)
    oversized["ciphertext_b64"] = base64.b64encode(os.urandom(OVERSIZED_CIPHERTEXT)).decode()
    checks.status("ciphertext over 128 KiB is 413", post(oversized), 413)
    huge_id = {**envelope(alice, bob), "client_message_id": "x" * 5000}
    checks.status("a 5,000-character message ID is 422, not a crash", post(huge_id), 422)
    raw = envelope(alice, bob)
    first = post(raw)
    checks.status("POST /v1/messages", first, 202)
    again = post(raw)
    checks.check(
        "an identical resend is idempotent",
        again.status_code == 202 and again.json() == {**first.json(), "duplicate": True},
        str(again.status_code),
    )
    altered = {**raw, "ciphertext_b64": base64.b64encode(os.urandom(32)).decode()}
    checks.status("same message ID, different content is 409", post(altered), 409)
    return first.json().get("message_id")


def check_inbox_and_acks(
    checks: Checks, relay: Relay, devices: Devices, *, text: str, ids: tuple[Any, Any]
) -> None:
    """Paging, each acknowledgement rule, then delivery through the real CLI.

    ``ids`` are Bob's two queued messages: the one he was notified of, and the one
    posted directly.
    """
    http = relay.http
    hinted_id, posted_id = ids
    alice_auth = bearer(devices.alice.bearer_token)
    bob_auth = bearer(devices.bob.bearer_token)
    inbox_url = f"{relay.base}/v1/messages/inbox"
    page_one = http.get(inbox_url, headers=bob_auth, params={"limit": 1}).json()
    page_two = http.get(
        inbox_url, headers=bob_auth, params={"limit": 1, "cursor": page_one["next_cursor"]}
    ).json()
    paged = [m["message_id"] for m in page_one["messages"] + page_two["messages"]]
    checks.check("GET inbox pages with a cursor", paged == sorted(ids), str(paged))
    checks.status(
        "inbox limit out of range is 422",
        http.get(inbox_url, headers=bob_auth, params={"limit": 0}),
        422,
    )
    ack = f"{relay.base}/v1/messages/{{}}/ack"
    checks.status(
        "acknowledging someone else's message is 404, like a missing one (BOLA)",
        http.post(ack.format(hinted_id), headers=alice_auth),
        404,
    )
    checks.status(
        "acknowledging an unknown message is 404",
        http.post(ack.format(2_000_000_000), headers=bob_auth),
        404,
    )
    checks.status(
        "an invalid acknowledgement body is 422",
        http.post(ack.format(posted_id), headers=bob_auth, json={"disposition": "bogus"}),
        422,
    )
    checks.status(
        "POST ack as rejected, with a reason",
        http.post(
            ack.format(posted_id),
            headers=bob_auth,
            json={"disposition": "rejected", "reason": "authentication_failed"},
        ),
        200,
    )
    with quiet():
        report = cli.sync_messages(devices.bob, devices.bob_store, http=http)
    checks.check(
        "end-to-end encrypted message delivered (CLI sync)",
        (devices.alice.identity.device_id, text) in report.delivered,
    )
    checks.status(
        "a repeated acknowledgement is idempotent",
        http.post(ack.format(hinted_id), headers=bob_auth),
        200,
    )
    checks.check(
        "inbox empty after acknowledgements",
        http.get(inbox_url, headers=bob_auth).json().get("messages") == [],
    )


def check_listen(checks: Checks, relay: Relay, devices: Devices, *, text: str) -> None:
    """The client's ``listen`` gets a message that is sent while it waits."""
    alice, bob = devices.alice, devices.bob
    received: list[list[str]] = []

    def sync() -> None:
        with quiet():
            report = cli.sync_messages(bob, devices.bob_store, http=relay.http)
            received.append([shown for _sender, shown in report.delivered])
            if len(received) == 1:
                cli.send_message(
                    alice, devices.alice_store, bob.identity.device_id, text, http=relay.http
                )
            else:
                sys.exit()  # ends the thread, and with it the endless loop

    client = cli.relay_for(bob, http=relay.http)
    listener = threading.Thread(target=listen, args=(client, sync), daemon=True)
    listener.start()
    listener.join(timeout=15)
    checks.check("a message shows up while the client listens", received == [[], [text]])


def check_websocket_rules(checks: Checks, relay: Relay, devices: Devices) -> None:
    print("WebSocket rules")
    bob_token = devices.bob.bearer_token
    with relay.connect() as websocket:
        websocket.send(json.dumps({"type": "hello"}))
        checks.check("a malformed first frame is closed", *closed_by_policy(websocket))
    with relay.connect() as websocket:
        checks.check(
            "a silent socket is closed after the auth timeout", *closed_by_policy(websocket)
        )
    used = relay.ticket_for(bob_token)
    with relay.connect() as websocket:
        websocket.send(json.dumps({"type": "auth", "ticket": used}))
        websocket.recv(timeout=10)
    with relay.connect() as websocket:
        websocket.send(json.dumps({"type": "auth", "ticket": used}))
        checks.check("a used ticket is refused", *closed_by_policy(websocket))
    time.sleep(0.5)  # let the relay finish unregistering the sockets closed above
    with contextlib.ExitStack() as stack:
        for _ in range(5):
            held = stack.enter_context(relay.open_socket(bob_token))
            held.recv(timeout=10)
        extra = stack.enter_context(relay.open_socket(bob_token))
        checks.check("a sixth socket for one device is refused", *closed_by_policy(extra))
    with relay.open_socket(bob_token) as websocket:
        websocket.recv(timeout=10)
        websocket.send(json.dumps({"type": "subscribe"}))
        checks.check("an unsupported action is closed", *closed_by_policy(websocket))
    with relay.open_socket(bob_token) as websocket:
        websocket.recv(timeout=10)
        websocket.send("not json")
        checks.check("a frame that is not JSON is closed", *closed_by_policy(websocket))


@contextlib.contextmanager
def raw_request(relay: Relay, line: str, header: str) -> Iterator[ssl.SSLSocket]:
    """Send the start of a request by hand, then do as the caller likes."""
    parts = urlsplit(relay.base)
    host = parts.hostname or ""
    with socket.socket() as raw:
        # Small, or the kernel would read an answer that the caller leaves alone.
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
        raw.settimeout(10)
        raw.connect((host, parts.port or 443))
        with tls_context().wrap_socket(raw, server_hostname=host) as tls:
            tls.sendall(f"{line} HTTP/1.1\r\nHost: {parts.netloc}\r\n{header}\r\n\r\n".encode())
            yield tls


def slow_sender_cut_off(relay: Relay, limit: float) -> tuple[bool, str]:
    """Send one byte a second until the connection ends."""
    with raw_request(relay, "POST /v1/messages", "Content-Length: 1000") as tls:
        tls.settimeout(1)
        started = time.monotonic()
        while time.monotonic() - started < limit + 5:
            try:
                tls.sendall(b"x")
                tls.recv(1024)
            except TimeoutError:
                continue  # no answer yet: one more byte
            except OSError:
                pass  # the connection was closed under us
            waited = time.monotonic() - started
            return waited > limit - 1, f"after {waited:.0f} s"
    return False, f"still open after {limit + 5:.0f} s"


def answer_cut_short(tls: ssl.SSLSocket, size: int) -> tuple[bool, str]:
    """Read what is left of a good answer that has been lying around unread."""
    received = b""
    with contextlib.suppress(OSError):
        while chunk := tls.recv(65536):
            received += chunk
    good = received.startswith(b"HTTP/1.1 200")
    return good and len(received) < size, f"{len(received):,} of {size:,} bytes arrived"


def check_time_limits(checks: Checks, relay: Relay, devices: Devices, limit: float) -> None:
    """Slow senders and readers are cut off, but a WebSocket may be silent for longer."""
    print("Time limits")
    token, inbox = devices.bob.bearer_token, "/v1/messages/inbox"
    with quiet():
        for _ in range(2):  # 240 KB, far more than the network holds for a slow reader
            cli.send_message(
                devices.alice,
                devices.alice_store,
                devices.bob.identity.device_id,
                "x" * 90_000,
                http=relay.http,
            )
    size = len(relay.http.get(f"{relay.base}{inbox}", headers=bearer(token)).content)
    with (
        raw_request(relay, f"GET {inbox}", f"Authorization: Bearer {token}") as unread,
        relay.open_socket(token) as websocket,
    ):
        websocket.recv(timeout=10)
        cut_off = slow_sender_cut_off(relay, limit)
        checks.check(f"a request that never ends is cut off after {limit:.0f} s", *cut_off)
        websocket.send(json.dumps({"type": "ping"}))
        answer = json.loads(websocket.recv(timeout=10))
        checks.check("a WebSocket outlives that limit", answer == {"type": "pong"})
        time.sleep(1)
        checks.check("an answer that nobody reads is cut off, too", *answer_cut_short(unread, size))


def check_revocation(checks: Checks, relay: Relay, devices: Devices) -> None:
    print("Revocation and clean-up")
    bob_token = devices.bob.bearer_token
    with relay.open_socket(bob_token) as websocket:
        websocket.recv(timeout=10)
        with quiet():
            cli.revoke_device(
                devices.bob, devices.bob_store, reason="retired", confirmed=True, http=relay.http
            )
        checks.check("revocation closes the device's open socket", *closed_by_policy(websocket))
    with quiet():
        cli.revoke_device(
            devices.alice, devices.alice_store, reason="retired", confirmed=True, http=relay.http
        )
    checks.status(
        "a revoked device's token stops working",
        relay.http.get(f"{relay.base}/v1/messages/inbox", headers=bearer(bob_token)),
        401,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", required=True, help="the relay's public https:// URL")
    parser.add_argument("--invite-token-file", type=Path)
    parser.add_argument(
        "--request-timeout", type=float, help="Caddy's limit in seconds; also checks that it works"
    )
    args = parser.parse_args(argv)

    base = args.url.rstrip("/")
    parts = urlsplit(base)
    if parts.scheme != "https" or not parts.hostname:
        parser.error("--url must be an https:// URL")
    invite = (
        args.invite_token_file.read_text(encoding="utf-8").strip()
        if args.invite_token_file
        else os.environ.get(cli.INVITE_TOKEN_ENV, "")
    )
    if not invite:
        parser.error(f"set {cli.INVITE_TOKEN_ENV} or pass --invite-token-file")

    checks = Checks()
    relay = Relay(
        base=base,
        ws_url=f"wss://{parts.netloc}/v1/ws",
        origin=Origin(f"https://{parts.netloc}"),
        invite=invite,
        http=httpx.Client(verify=tls_context(), timeout=15),
    )
    started = time.monotonic()
    print(f"End-to-end checks against {base}")
    check_transport(checks, parts.hostname, parts.port or 443)
    check_edge(checks, relay)
    with tempfile.TemporaryDirectory() as directory:
        devices = Devices.create(Path(directory))
        if not check_registration(checks, relay, devices):
            print("cannot continue without registered devices")
            return 1
        check_key_directory(checks, relay, devices)
        check_messaging(checks, relay, devices)
        check_websocket_rules(checks, relay, devices)
        if args.request_timeout:
            check_time_limits(checks, relay, devices, args.request_timeout)
        check_revocation(checks, relay, devices)

    elapsed = time.monotonic() - started
    total = checks.passed + checks.failures
    summary = (
        f"all {total} checks passed"
        if not checks.failures
        else f"{checks.failures} of {total} checks failed"
    )
    print(f"{summary} in {elapsed:.0f} s")
    return 1 if checks.failures else 0


if __name__ == "__main__":
    sys.exit(main())
