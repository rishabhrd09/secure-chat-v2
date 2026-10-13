"""Length-prefixed framing for TCP/TLS sockets.

TCP is a byte stream: one ``send`` is not guaranteed to match one ``recv``.
A four-byte big-endian length prefix provides deterministic message boundaries.
"""

from __future__ import annotations

import socket
import struct

MAX_FRAME_BYTES = 64 * 1024
_HEADER = struct.Struct("!I")


class FramingError(Exception):
    pass


def recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise FramingError("connection closed while receiving a frame")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def send_frame(sock: socket.socket, message: str) -> None:
    body = message.encode("utf-8")
    if len(body) > MAX_FRAME_BYTES:
        raise FramingError(f"frame exceeds {MAX_FRAME_BYTES} bytes")
    sock.sendall(_HEADER.pack(len(body)) + body)


def recv_frame(sock: socket.socket) -> str:
    (length,) = _HEADER.unpack(recv_exact(sock, _HEADER.size))
    if length > MAX_FRAME_BYTES:
        raise FramingError(f"peer advertised oversized frame: {length} bytes")
    return recv_exact(sock, length).decode("utf-8", errors="strict")
