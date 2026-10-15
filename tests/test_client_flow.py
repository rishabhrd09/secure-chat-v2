"""End-to-end CLI flows against the in-process relay."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from secure_chat_foundation.api.models import EncryptedMessage


def test_cli_round_trip_and_reply(make_device, relay, capsys):
    alice = make_device("alice-device")
    bob = make_device("bob-device")

    alice.send(bob, "hello bob")
    with relay.app.state.session_factory() as session:
        stored = session.scalars(select(EncryptedMessage)).all()
    assert len(stored) == 1
    assert "hello bob" not in (stored[0].ciphertext_b64 or "")

    bob.sync()
    assert "<alice-device> hello bob" in capsys.readouterr().out

    bob.send(alice, "hi alice")
    alice.sync()
    assert "<bob-device> hi alice" in capsys.readouterr().out


def test_a_message_the_relay_refuses_does_not_block_later_ones(make_device, capsys):
    alice, bob = make_device("alice-device"), make_device("bob-device")
    # Over the relay's 128 KiB ciphertext limit: refused for good (413).
    with pytest.raises(RuntimeError, match="413"):
        alice.send(bob, "x" * (130 * 1024))
    assert alice.reload().outbox == []

    # The refused message carried the session start, so the next send starts a new
    # session; otherwise Bob could not decrypt anything that follows.
    alice.send(bob, "small enough")
    bob.sync()
    assert "<alice-device> small enough" in capsys.readouterr().out
    assert bob.reload().quarantine == []
