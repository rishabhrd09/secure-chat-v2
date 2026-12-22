from __future__ import annotations

import socket
import ssl
import threading
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from secure_chat_foundation.tls_lab import cli
from secure_chat_foundation.tls_lab.contexts import TLSIdentity
from secure_chat_foundation.tls_lab.framing import FramingError, recv_frame, send_frame
from secure_chat_foundation.tls_lab.peer import (
    TLSLabError,
    connect_once,
    serve_downgrade_once,
    serve_once,
)

import pki_helpers

pytestmark = pytest.mark.skipif(not pki_helpers.HAVE_OPENSSL, reason="openssl unavailable")


@pytest.fixture
def pki(tmp_path: Path) -> Path:
    pki_helpers.make_ca(tmp_path)
    pki_helpers.make_leaf(tmp_path, "alice", "alice.local")
    pki_helpers.make_leaf(tmp_path, "bob", "bob.local")
    return tmp_path


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_tls13_mutual_auth_and_hostname_validation(pki: Path):
    port = free_port()
    bob = TLSIdentity(pki / "bob.crt", pki / "bob.key", pki / "root-ca.crt")
    alice = TLSIdentity(pki / "alice.crt", pki / "alice.key", pki / "root-ca.crt")
    result: dict[str, str] = {}

    def server() -> None:
        result["server"] = serve_once(bob, port=port)

    thread = threading.Thread(target=server, daemon=True)
    thread.start()
    # Retry briefly because the thread must bind before the client connects.
    for _ in range(50):
        try:
            client_result = connect_once(
                alice,
                connect_host="127.0.0.1",
                server_name="bob.local",
                port=port,
                message="framed secret",
            )
            break
        except ConnectionRefusedError:
            time.sleep(0.02)
    else:
        raise AssertionError("server did not start")
    thread.join(5)
    assert "TLSv1.3" in client_result
    assert "response='echo:framed secret'" in client_result
    assert "received='framed secret'" in result["server"]


def test_wrong_hostname_is_rejected(pki: Path):
    port = free_port()
    bob = TLSIdentity(pki / "bob.crt", pki / "bob.key", pki / "root-ca.crt")
    alice = TLSIdentity(pki / "alice.crt", pki / "alice.key", pki / "root-ca.crt")

    def server() -> None:
        try:
            serve_once(bob, port=port)
        except ssl.SSLError:
            pass

    thread = threading.Thread(target=server, daemon=True)
    thread.start()
    time.sleep(0.05)
    with pytest.raises(ssl.SSLCertVerificationError):
        connect_once(
            alice,
            connect_host="127.0.0.1",
            server_name="mallory.local",
            port=port,
        )
    thread.join(2)


def test_strict_policy_blocks_starttls_downgrade(pki: Path):
    port = free_port()
    alice = TLSIdentity(pki / "alice.crt", pki / "alice.key", pki / "root-ca.crt")
    result: dict[str, str] = {}

    def downgrade_server() -> None:
        result["server"] = serve_downgrade_once(port=port)

    thread = threading.Thread(target=downgrade_server, daemon=True)
    thread.start()
    time.sleep(0.05)
    with pytest.raises(TLSLabError):
        connect_once(
            alice,
            connect_host="127.0.0.1",
            server_name="bob.local",
            port=port,
            strict=True,
        )
    thread.join(2)
    assert result["server"] == "strict client aborted before sending plaintext"


def _identity(pki: Path, name: str) -> TLSIdentity:
    return TLSIdentity(pki / f"{name}.crt", pki / f"{name}.key", pki / "root-ca.crt")


def _options(pki: Path, name: str) -> list[str]:
    """The same identity, as command-line options."""
    identity = _identity(pki, name)
    return ["--cert", str(identity.cert), "--key", str(identity.key), "--ca", str(identity.ca)]


def _against(server: Callable[[], object], client: Callable[[], object]) -> None:
    """Run the server in a thread, and the client as soon as the server listens."""
    thread = threading.Thread(target=server, daemon=True)
    thread.start()
    try:
        for _ in range(100):
            try:
                client()
                return
            except ConnectionRefusedError:
                time.sleep(0.02)
        raise AssertionError("server did not start")
    finally:
        thread.join(5)


def test_the_server_refuses_a_client_from_another_ca(pki: Path):
    # The "mutual" in mTLS: the right name is not enough, the right CA has to sign it.
    pki_helpers.make_ca(pki, "other-ca")
    pki_helpers.make_leaf(pki, "mallory", "alice.local", ca="other-ca")
    port = free_port()
    refused: list[ssl.SSLError] = []

    def server() -> None:
        try:
            serve_once(_identity(pki, "bob"), port=port)
        except ssl.SSLError as exc:
            refused.append(exc)

    def client() -> None:
        with pytest.raises((ssl.SSLError, ConnectionResetError, FramingError)):
            connect_once(
                _identity(pki, "mallory"),
                connect_host="127.0.0.1",
                server_name="bob.local",
                port=port,
            )

    _against(server, client)
    assert "certificate verify failed" in str(refused[0])


def test_the_serve_and_connect_commands(pki: Path, capsys):
    port = ["--port", str(free_port())]
    keys = pki / "keys.log"
    _against(
        lambda: cli.main(["serve", *port, *_options(pki, "bob")]),
        lambda: cli.main(
            ["connect", *port, *_options(pki, "alice"), "--message", "hi", "--keylog", str(keys)]
        ),
    )
    output = capsys.readouterr().out
    assert "peer CN=bob.local" in output and "response='echo:hi'" in output
    assert "peer CN=alice.local" in output and "received='hi'" in output
    assert "CLIENT_TRAFFIC_SECRET_0" in keys.read_text()  # what Wireshark needs


def test_a_client_that_falls_back_to_cleartext_is_read_by_the_attacker(pki: Path, capsys):
    port = ["--port", str(free_port())]
    client = ["connect", *port, *_options(pki, "alice"), "--message", "my password"]
    _against(
        lambda: cli.main(["downgrade-server", *port]),
        lambda: cli.main([*client, "--legacy-cleartext-fallback"]),
    )
    output = capsys.readouterr().out
    assert "legacy client exposed plaintext='my password'" in output
    assert "WARNING: cleartext fallback response='intercepted:my password'" in output


@pytest.mark.parametrize(
    ("answers", "problem"),
    [
        (["chat_bye"], "expected 'chat_reply', received 'chat_bye'"),
        (["chat_reply", "chat_MAYBE"], "unexpected STARTTLS response: 'chat_MAYBE'"),
    ],
)
def test_an_answer_outside_the_protocol_ends_the_exchange(pki: Path, answers, problem):
    with socket.create_server(("127.0.0.1", 0)) as listener:

        def server() -> None:
            raw, _address = listener.accept()
            with raw:
                for answer in answers:
                    recv_frame(raw)
                    send_frame(raw, answer)

        def client() -> None:
            with pytest.raises(TLSLabError, match=problem):
                connect_once(
                    _identity(pki, "alice"),
                    connect_host="127.0.0.1",
                    server_name="bob.local",
                    port=listener.getsockname()[1],
                )

        _against(server, client)


def test_a_missing_certificate_is_named(pki: Path):
    with pytest.raises(FileNotFoundError, match="TLS private key not found: .*carol.key"):
        TLSIdentity(pki / "bob.crt", pki / "carol.key", pki / "root-ca.crt").validate()
