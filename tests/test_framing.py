from __future__ import annotations

import socket
import struct

import pytest

from secure_chat_foundation.tls_lab.framing import FramingError, recv_frame, send_frame


def test_length_prefixed_frame_round_trip():
    first, second = socket.socketpair()
    with first, second:
        send_frame(first, "hello " * 1000)
        assert recv_frame(second) == "hello " * 1000


def test_oversized_frame_is_rejected():
    first, second = socket.socketpair()
    with first, second:
        with pytest.raises(FramingError):
            send_frame(first, "x" * (64 * 1024 + 1))


def test_a_peer_that_announces_too_much_is_refused_before_anything_is_read():
    first, second = socket.socketpair()
    with first, second:
        first.sendall(struct.pack("!I", 64 * 1024 + 1))
        with pytest.raises(FramingError, match="oversized frame: 65537 bytes"):
            recv_frame(second)
