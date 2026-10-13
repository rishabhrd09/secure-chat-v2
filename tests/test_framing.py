from __future__ import annotations

import socket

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
