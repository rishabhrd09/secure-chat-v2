from __future__ import annotations

import socket
import ssl
import threading
from pathlib import Path

import pytest

from secure_chat_foundation.tls_lab.contexts import TLSIdentity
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
            import time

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
    import time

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
    import time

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
