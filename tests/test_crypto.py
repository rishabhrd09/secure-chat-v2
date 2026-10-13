from __future__ import annotations

from copy import deepcopy

import pytest

from secure_chat_foundation.crypto.identity import IdentityKeyPair, PublicBundle, safety_number
from secure_chat_foundation.crypto.ratchet import ReplayDetected, SkipLimitExceeded
from secure_chat_foundation.crypto.session import (
    AuthenticationFailed,
    EncryptedEnvelope,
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
    forged["message_number"] = receiver.receiving_chain.max_skip + 1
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
