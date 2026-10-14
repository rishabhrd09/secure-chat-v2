#!/usr/bin/env python3
"""Smoke and security checks against a running relay, over the real network.

    SECURE_CHAT_INVITE_TOKEN=... python scripts/smoke_test.py --url https://chat.example.org

The invite token comes from SECURE_CHAT_INVITE_TOKEN or --invite-token-file.
To trust a private CA (the local rehearsal), set SSL_CERT_FILE.

The script registers two throwaway devices and exchanges an end-to-end
encrypted message through the relay, with a WebSocket hint. It then runs the
negative checks a reviewer would try, and revokes both devices at the end.
Exit status 0 means every check passed. It never prints secrets.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import secrets
import socket
import ssl
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from websockets.exceptions import InvalidStatus
from websockets.sync.client import connect

from secure_chat_foundation.client import cli
from secure_chat_foundation.client.store import KdfParams, StateFile
from secure_chat_foundation.crypto.session import SessionState

# Throwaway devices; the weakest KDF the store accepts keeps the run quick.
SMOKE_KDF = KdfParams(time_cost=1, memory_cost_kib=8 * 1024, parallelism=1)


class Checks:
    def __init__(self) -> None:
        self.failures = 0

    def check(self, name: str, condition: bool, detail: str = "") -> None:
        mark = "PASS" if condition else "FAIL"
        self.failures += 0 if condition else 1
        print(f"  [{mark}] {name}" + (f" ({detail})" if detail else ""))

    def attempt(self, name: str, action: Callable[[], str | None]) -> None:
        try:
            detail = action()
        except Exception as exc:  # report every failure, then keep going
            self.check(name, False, f"{type(exc).__name__}: {exc}")
        else:
            self.check(name, True, detail or "")


def tls_context() -> ssl.SSLContext:
    cafile = os.environ.get("SSL_CERT_FILE")
    return ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()


def tls_handshake(host: str, port: int, *, max_version: ssl.TLSVersion | None = None) -> str:
    context = tls_context()
    if max_version is not None:
        context.maximum_version = max_version
    with socket.create_connection((host, port), timeout=10) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            cipher = tls.cipher()
            return f"{tls.version()} {cipher[0] if cipher else ''}"


@contextlib.contextmanager
def quiet() -> Iterator[None]:
    """The CLI functions print progress; keep the report readable."""
    with contextlib.redirect_stdout(io.StringIO()):
        yield


def refused_before_upgrade(url: str, *, origin: str) -> tuple[bool, str]:
    """Pass only on an HTTP 403 to the upgrade itself.

    Any close after the upgrade proves nothing: the relay closes every socket
    that does not authenticate within its timeout.
    """
    try:
        with connect(url, origin=origin, ssl=tls_context(), open_timeout=10):
            return False, "upgrade accepted"
    except InvalidStatus as exc:
        return exc.response.status_code == 403, f"HTTP {exc.response.status_code}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", required=True, help="the relay's public https:// URL")
    parser.add_argument("--invite-token-file", type=Path)
    args = parser.parse_args(argv)

    base = args.url.rstrip("/")
    parts = urlsplit(base)
    if parts.scheme != "https" or not parts.hostname:
        parser.error("--url must be an https:// URL")
    host, port = parts.hostname, parts.port or 443
    origin = f"https://{parts.netloc}"
    ws_url = f"wss://{parts.netloc}/v1/ws"
    invite = (
        args.invite_token_file.read_text(encoding="utf-8").strip()
        if args.invite_token_file
        else os.environ.get(cli.INVITE_TOKEN_ENV, "")
    )
    if not invite:
        parser.error(f"set {cli.INVITE_TOKEN_ENV} or pass --invite-token-file")

    checks = Checks()
    http = httpx.Client(verify=tls_context(), timeout=15)
    print(f"Smoke test against {base}")

    print("Transport")
    checks.attempt("TLS 1.3 handshake", lambda: tls_handshake(host, port))
    try:
        tls_handshake(host, port, max_version=ssl.TLSVersion.TLSv1_2)
        legacy_refused = False
    except (ssl.SSLError, OSError):
        legacy_refused = True
    checks.check("TLS 1.2 is refused", legacy_refused)
    if port == 443:
        redirect = httpx.get(f"http://{host}/healthz", follow_redirects=False, timeout=15)
        checks.check(
            "plain HTTP redirects to HTTPS",
            redirect.status_code in (301, 308)
            and redirect.headers.get("location", "").startswith("https://"),
            str(redirect.status_code),
        )

    print("Edge")
    health = http.get(f"{base}/healthz")
    checks.check("liveness probe", health.status_code == 200)
    checks.check("readiness probe", http.get(f"{base}/readyz").status_code == 200)
    hsts = health.headers.get("strict-transport-security", "")
    checks.check("HSTS for a year", "max-age=31536000" in hsts, hsts)
    checks.check("nosniff", health.headers.get("x-content-type-options") == "nosniff")
    checks.check("responses are not cached", health.headers.get("cache-control") == "no-store")
    checks.check("no Server header", "server" not in health.headers)
    checks.check("request ID echoed", bool(health.headers.get("x-request-id")))
    for path in ("/docs", "/openapi.json"):
        checks.check(f"{path} is not exposed", http.get(f"{base}{path}").status_code == 404)

    print("Registration")
    with tempfile.TemporaryDirectory() as directory:
        suffix = secrets.token_hex(4)
        passphrase = secrets.token_urlsafe(24)
        devices = {}
        for name in ("alice", "bob"):
            store = StateFile(Path(directory) / f"{name}.json", passphrase, kdf=SMOKE_KDF)
            devices[name] = (store, store.create(f"smoke-{suffix}-{name}"))
        (alice_store, alice), (bob_store, bob) = devices["alice"], devices["bob"]

        no_invite = http.post(
            f"{base}/v1/devices/register", json=alice.identity.public_bundle().as_dict()
        )
        checks.check("registration without an invite is refused", no_invite.status_code == 403)

        def register_both() -> str:
            with quiet():
                cli.register(alice, alice_store, base, invite_token=invite, http=http)
                cli.register(bob, bob_store, base, invite_token=invite, http=http)
            return f"{alice.identity.device_id}, {bob.identity.device_id}"

        checks.attempt("two devices register with the invite", register_both)
        if not (alice.bearer_token and bob.bearer_token):
            print("cannot continue without registered devices")
            return 1
        anonymous = http.get(f"{base}/v1/devices/{bob.identity.device_id}/bundle")
        checks.check("key directory needs a device token", anonymous.status_code == 401)

        print("Messaging")
        checks.check(
            "WebSocket with a foreign Origin is refused",
            *refused_before_upgrade(ws_url, origin="https://evil.example"),
        )
        ticket = http.post(
            f"{base}/v1/ws-ticket", headers={"Authorization": f"Bearer {bob.bearer_token}"}
        ).json()["ticket"]
        checks.check(
            "WebSocket ticket in the URL is refused",
            *refused_before_upgrade(f"{ws_url}?ticket={ticket}", origin=origin),
        )
        ticket = http.post(
            f"{base}/v1/ws-ticket", headers={"Authorization": f"Bearer {bob.bearer_token}"}
        ).json()["ticket"]
        text = f"smoke test {suffix}"
        message_id = None
        with connect(ws_url, origin=origin, ssl=tls_context(), open_timeout=10) as websocket:
            websocket.send(json.dumps({"type": "auth", "ticket": ticket}))
            ready = json.loads(websocket.recv(timeout=10))
            checks.check("WSS first-frame authentication", ready.get("type") == "ready")
            with quiet():
                cli.send_message(alice, alice_store, bob.identity.device_id, text, http=http)
            hint = json.loads(websocket.recv(timeout=10))
            checks.check("WSS message_available hint", hint.get("type") == "message_available")
            message_id = hint.get("message_id")

        forged = SessionState.initiate(bob.identity, alice.identity.public_bundle()).encrypt(b"x")
        spoof = http.post(
            f"{base}/v1/messages",
            headers={"Authorization": f"Bearer {alice.bearer_token}"},
            json=forged.as_dict(),
        )
        checks.check("cannot send as another device", spoof.status_code == 403)
        stolen = http.post(
            f"{base}/v1/messages/{message_id}/ack",
            headers={"Authorization": f"Bearer {alice.bearer_token}"},
        )
        checks.check("cannot acknowledge someone else's message (BOLA)", stolen.status_code == 403)

        with quiet():
            report = cli.sync_messages(bob, bob_store, http=http)
        checks.check(
            "end-to-end encrypted message delivered",
            (alice.identity.device_id, text) in report.delivered,
        )
        inbox = http.get(
            f"{base}/v1/messages/inbox", headers={"Authorization": f"Bearer {bob.bearer_token}"}
        )
        checks.check("inbox empty after acknowledgement", inbox.json().get("messages") == [])

        print("Clean-up")
        bob_token = bob.bearer_token
        with quiet():
            cli.revoke_device(alice, alice_store, reason="retired", confirmed=True, http=http)
            cli.revoke_device(bob, bob_store, reason="retired", confirmed=True, http=http)
        time.sleep(0.2)
        after = http.get(
            f"{base}/v1/messages/inbox", headers={"Authorization": f"Bearer {bob_token}"}
        )
        checks.check("revoked device token stops working", after.status_code == 401)

    print(f"{'all checks passed' if not checks.failures else f'{checks.failures} check(s) failed'}")
    return 1 if checks.failures else 0


if __name__ == "__main__":
    sys.exit(main())
