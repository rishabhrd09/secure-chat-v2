from __future__ import annotations

import uuid
from copy import deepcopy
from dataclasses import replace

import pytest

from secure_chat_foundation.crypto.identity import IdentityKeyPair, PublicBundle, safety_number
from secure_chat_foundation.crypto.ratchet import MAX_SKIP, ReplayDetected, SkipLimitExceeded
from secure_chat_foundation.crypto.session import (
    AuthenticationFailed,
    EncryptedEnvelope,
    EnvelopeMismatch,
    SessionError,
    SessionState,
)


def identities():
    return IdentityKeyPair.generate("alice-device"), IdentityKeyPair.generate("bob-device")


def test_bundle_signature_and_safety_number_are_verifiable_and_symmetric():
    alice, bob = identities()
    alice.public_bundle().verify_self_signature()
    bob.public_bundle().verify_self_signature()
    assert safety_number(alice.public_bundle(), bob.public_bundle()) == safety_number(
        bob.public_bundle(), alice.public_bundle()
    )


def test_tampered_bundle_is_rejected():
    alice, _ = identities()
    bundle = alice.public_bundle().as_dict()
    bundle["agreement_public_key_b64"] = "A" * 43 + "="
    with pytest.raises(ValueError):
        PublicBundle.from_dict(bundle).verify_self_signature()


def test_authenticated_session_round_trip_and_separate_directions():
    alice, bob = identities()
    alice_session = SessionState.initiate(alice, bob.public_bundle())
    first = alice_session.encrypt(b"hello bob")
    assert first.session_init is not None

    bob_session = SessionState.accept(bob, alice.public_bundle(), first.session_init)
    assert bob_session.decrypt(first) == b"hello bob"

    reply = bob_session.encrypt(b"hello alice")
    assert reply.session_init is None
    assert alice_session.decrypt(reply) == b"hello alice"
    assert first.ciphertext_b64 != reply.ciphertext_b64


def test_each_message_uses_new_key_and_out_of_order_delivery_works():
    alice, bob = identities()
    sender = SessionState.initiate(alice, bob.public_bundle())
    envelopes = [sender.encrypt(f"m{i}".encode()) for i in range(3)]
    receiver = SessionState.accept(bob, alice.public_bundle(), envelopes[0].session_init)

    assert receiver.decrypt(envelopes[2]) == b"m2"
    assert receiver.decrypt(envelopes[0]) == b"m0"
    assert receiver.decrypt(envelopes[1]) == b"m1"


def test_replay_is_rejected():
    alice, bob = identities()
    sender = SessionState.initiate(alice, bob.public_bundle())
    envelope = sender.encrypt(b"once")
    receiver = SessionState.accept(bob, alice.public_bundle(), envelope.session_init)
    assert receiver.decrypt(envelope) == b"once"
    with pytest.raises(ReplayDetected):
        receiver.decrypt(envelope)


def test_tamper_does_not_advance_receive_state():
    alice, bob = identities()
    sender = SessionState.initiate(alice, bob.public_bundle())
    envelope = sender.encrypt(b"authentic")
    receiver = SessionState.accept(bob, alice.public_bundle(), envelope.session_init)

    raw = envelope.as_dict()
    ciphertext = raw["ciphertext_b64"]
    raw["ciphertext_b64"] = ("A" if ciphertext[0] != "A" else "B") + ciphertext[1:]
    tampered = EncryptedEnvelope.from_dict(raw)
    with pytest.raises(AuthenticationFailed):
        receiver.decrypt(tampered)

    # The valid envelope still decrypts because failed auth was not committed.
    assert receiver.decrypt(envelope) == b"authentic"


def test_skip_limit_prevents_unbounded_work():
    alice, bob = identities()
    sender = SessionState.initiate(alice, bob.public_bundle())
    first = sender.encrypt(b"first")
    receiver = SessionState.accept(bob, alice.public_bundle(), first.session_init)
    forged = deepcopy(first.as_dict())
    forged["message_number"] = MAX_SKIP + 1
    with pytest.raises(SkipLimitExceeded):
        receiver.decrypt(EncryptedEnvelope.from_dict(forged))


def test_serialized_sessions_continue_in_sync():
    alice, bob = identities()
    alice_session = SessionState.initiate(alice, bob.public_bundle())
    first = alice_session.encrypt(b"one")
    bob_session = SessionState.accept(bob, alice.public_bundle(), first.session_init)
    assert bob_session.decrypt(first) == b"one"

    restored_alice = SessionState.from_dict(alice_session.to_dict())
    restored_bob = SessionState.from_dict(bob_session.to_dict())
    second = restored_alice.encrypt(b"two")
    assert restored_bob.decrypt(second) == b"two"


def test_skipped_keys_do_not_pile_up():
    # A sender who leaves a gap before every message used to make us store keys forever.
    alice, bob = identities()
    sender = SessionState.initiate(alice, bob.public_bundle())
    first = sender.encrypt(b"first")
    receiver = SessionState.accept(bob, alice.public_bundle(), first.session_init)
    receiver.decrypt(first)
    delayed = []
    for _ in range(4):
        delayed.append([sender.encrypt(b"delayed") for _ in range(MAX_SKIP)])
        receiver.decrypt(sender.encrypt(b"in time"))
        assert len(receiver.receiving_chain.skipped_message_keys) == MAX_SKIP

    # The newest gap can still be filled, in any order. The keys of older ones are gone.
    for envelope in reversed(delayed[-1]):
        assert receiver.decrypt(envelope) == b"delayed"
    assert receiver.receiving_chain.skipped_message_keys == {}
    with pytest.raises(ReplayDetected):
        receiver.decrypt(delayed[0][0])


@pytest.mark.parametrize(
    ("changes", "error"),
    [
        ({"version": 2}, "unsupported envelope version"),
        ({"session_id": str(uuid.uuid4())}, "belongs to another session"),
        ({"sender_device_id": "mallory-device"}, "unexpected sender"),
        ({"recipient_device_id": "carol-device"}, "addressed to another device"),
        ({"message_number": -1}, "cannot be negative"),
        ({"client_message_id": "7"}, "must be a UUID"),
        ({"client_message_id": f"{{{uuid.uuid4()}}}"}, "canonical UUID"),
    ],
)
def test_an_envelope_that_was_relabelled_is_refused_and_changes_nothing(changes, error):
    alice, bob = identities()
    envelope = SessionState.initiate(alice, bob.public_bundle()).encrypt(b"hello")
    receiver = SessionState.accept(bob, alice.public_bundle(), envelope.session_init)
    before = receiver.to_dict()
    with pytest.raises(SessionError, match=error):
        receiver.decrypt(replace(envelope, **changes))
    assert receiver.to_dict() == before
    assert receiver.decrypt(envelope) == b"hello"


def test_a_session_start_counts_only_between_the_two_devices_that_signed_for_it():
    alice, bob = identities()
    carol = IdentityKeyPair.generate("carol-device")
    session_init = SessionState.initiate(alice, bob.public_bundle()).pending_session_init
    # The relay passes Alice's start for Bob on to Carol, or to Bob as coming from Carol.
    with pytest.raises(EnvelopeMismatch, match="addressed to another device"):
        SessionState.accept(carol, alice.public_bundle(), session_init)
    with pytest.raises(EnvelopeMismatch, match="does not match pinned peer"):
        SessionState.accept(bob, carol.public_bundle(), session_init)
    with pytest.raises(SessionError, match="unsupported session-init version"):
        SessionState.accept(bob, alice.public_bundle(), replace(session_init, version=2))


def test_a_session_needs_two_devices_and_a_known_role():
    alice, bob = identities()
    with pytest.raises(SessionError, match="same device"):
        SessionState.initiate(alice, alice.public_bundle())
    saved = SessionState.initiate(alice, bob.public_bundle()).to_dict()
    with pytest.raises(SessionError, match="invalid session role"):
        SessionState.from_dict({**saved, "role": "observer"})
