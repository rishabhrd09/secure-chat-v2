"""End-to-end CLI flows against the in-process relay."""

from __future__ import annotations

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
