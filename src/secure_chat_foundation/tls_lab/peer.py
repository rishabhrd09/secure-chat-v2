"""Small STARTTLS-style teaching lab retained from the college assignment.

The main portfolio application uses HTTPS/WSS directly.  This separate lab
exists to demonstrate TCP framing, certificate validation, TLS 1.3 mTLS, and
why opportunistic cleartext fallback enables downgrade attacks.
"""

from __future__ import annotations

import socket
import ssl
from pathlib import Path

from .contexts import TLSIdentity, client_context, peer_summary, server_context
from .framing import FramingError, recv_frame, send_frame

HELLO = "chat_hello"
REPLY = "chat_reply"
STARTTLS = "chat_STARTTLS"
STARTTLS_ACK = "chat_STARTTLS_ACK"
STARTTLS_NOT_SUPPORTED = "chat_STARTTLS_NOT_SUPPORTED"


class TLSLabError(Exception):
    pass


def serve_once(
    identity: TLSIdentity,
    *,
    host: str = "127.0.0.1",
    port: int = 12326,
    timeout: float = 60.0,
    keylog: Path | None = None,
) -> str:
    context = server_context(identity, keylog=keylog)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, port))
        listener.listen(1)
        listener.settimeout(timeout)
        raw, _address = listener.accept()
        with raw:
            raw.settimeout(timeout)
            _expect(raw, HELLO)
            send_frame(raw, REPLY)
            _expect(raw, STARTTLS)
            send_frame(raw, STARTTLS_ACK)
            with context.wrap_socket(raw, server_side=True) as tls_socket:
                message = recv_frame(tls_socket)
                send_frame(tls_socket, f"echo:{message}")
                return f"{peer_summary(tls_socket)}; received={message!r}"


def connect_once(
    identity: TLSIdentity,
    *,
    connect_host: str,
    server_name: str,
    port: int = 12326,
    message: str = "hello over TLS",
    strict: bool = True,
    timeout: float = 10.0,
    keylog: Path | None = None,
) -> str:
    raw = socket.create_connection((connect_host, port), timeout=timeout)
    with raw:
        raw.settimeout(timeout)
        send_frame(raw, HELLO)
        _expect(raw, REPLY)
        send_frame(raw, STARTTLS)
        response = recv_frame(raw)
        if response == STARTTLS_NOT_SUPPORTED:
            if strict:
                raise TLSLabError("STARTTLS was refused; strict policy aborted the connection")
            send_frame(raw, message)
            return f"WARNING: cleartext fallback response={recv_frame(raw)!r}"
        if response != STARTTLS_ACK:
            raise TLSLabError(f"unexpected STARTTLS response: {response!r}")
        context = client_context(identity, keylog=keylog)
        with context.wrap_socket(raw, server_hostname=server_name) as tls_socket:
            send_frame(tls_socket, message)
            reply = recv_frame(tls_socket)
            return f"{peer_summary(tls_socket)}; response={reply!r}"


def serve_downgrade_once(
    *,
    host: str = "127.0.0.1",
    port: int = 12326,
    timeout: float = 10.0,
) -> str:
    """Simulate a STARTTLS-stripping endpoint for the local educational lab."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, port))
        listener.listen(1)
        listener.settimeout(timeout)
        raw, _address = listener.accept()
        with raw:
            raw.settimeout(timeout)
            _expect(raw, HELLO)
            send_frame(raw, REPLY)
            _expect(raw, STARTTLS)
            send_frame(raw, STARTTLS_NOT_SUPPORTED)
            try:
                plaintext = recv_frame(raw)
            except (FramingError, OSError):
                return "strict client aborted before sending plaintext"
            send_frame(raw, f"intercepted:{plaintext}")
            return f"legacy client exposed plaintext={plaintext!r}"


def _expect(sock: socket.socket, expected: str) -> None:
    received = recv_frame(sock)
    if received != expected:
        raise TLSLabError(f"expected {expected!r}, received {received!r}")
