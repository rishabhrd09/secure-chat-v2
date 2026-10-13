#!/usr/bin/env python3
"""Run a deterministic end-to-end demo without starting an external server."""

from __future__ import annotations

import tempfile
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import select

from secure_chat_foundation.api.app import create_app
from secure_chat_foundation.api.models import EncryptedMessage
from secure_chat_foundation.config import Settings
from secure_chat_foundation.crypto.identity import IdentityKeyPair, safety_number
from secure_chat_foundation.crypto.session import EncryptedEnvelope, SessionState


def main() -> None:
    with tempfile.TemporaryDirectory() as directory:
        settings = Settings(
            database_url=f"sqlite:///{Path(directory) / 'demo.db'}",
            rate_limit_requests=1000,
        )
        app = create_app(settings)
        with TestClient(app) as client:
            alice = IdentityKeyPair.generate("alice-laptop")
            bob = IdentityKeyPair.generate("bob-laptop")
            alice_token = register(client, alice)
            bob_token = register(client, bob)

            print("\n1. Public identity verification")
            print(safety_number(alice.public_bundle(), bob.public_bundle()))

            print("\n2. Alice creates an authenticated X25519 session and encrypts")
            alice_session = SessionState.initiate(alice, bob.public_bundle())
            envelope = alice_session.encrypt(b"Meet at 10:00")
            response = client.post(
                "/v1/messages",
                headers=bearer(alice_token),
                json=envelope.as_dict(),
            )
            response.raise_for_status()
            message_id = int(response.json()["message_id"])
            print(
                f"relay accepted opaque envelope id={message_id}, "
                f"session={envelope.session_id}, n={envelope.message_number}"
            )

            print("\n3. Database inspection: ciphertext is present; plaintext is absent")
            with app.state.session_factory() as session:
                row = session.scalar(
                    select(EncryptedMessage).where(EncryptedMessage.id == message_id)
                )
                assert row is not None
                assert "Meet at 10:00" not in row.ciphertext_b64
                print(f"stored ciphertext (first 48 chars): {row.ciphertext_b64[:48]}…")

            print("\n4. Bob fetches only his inbox and decrypts locally")
            inbox = client.get("/v1/messages/inbox", headers=bearer(bob_token))
            inbox.raise_for_status()
            # Decrypt exactly what the relay returned, not Alice's local object.
            received = EncryptedEnvelope.from_dict(inbox.json()["messages"][0])
            assert received.session_init is not None
            bob_session = SessionState.accept(
                bob,
                alice.public_bundle(),
                received.session_init,
            )
            plaintext = bob_session.decrypt(received).decode()
            print(f"Bob decrypted: {plaintext!r}")
            client.post(
                f"/v1/messages/{message_id}/ack",
                headers=bearer(bob_token),
            ).raise_for_status()
            with app.state.session_factory() as session:
                purged = session.get(EncryptedMessage, message_id)
                assert purged is not None and purged.ciphertext_b64 is None
            print("after Bob's ack, the relay keeps no ciphertext (only a tombstone)")

            print("\n5. Bob replies with a fresh directional message key")
            reply = bob_session.encrypt(b"Confirmed")
            print(
                f"reply message number={reply.message_number}; "
                f"ciphertext={reply.ciphertext_b64[:36]}…"
            )
            assert alice_session.decrypt(reply) == b"Confirmed"

            print(
                "\n✓ Demo complete: transport authorization + server-blind ciphertext "
                "+ local E2EE mechanics"
            )
            print("  Scope reminder: this is an educational ratchet, not the Signal protocol.")


def register(client: TestClient, identity: IdentityKeyPair) -> str:
    response = client.post("/v1/devices/register", json=identity.public_bundle().as_dict())
    response.raise_for_status()
    return str(response.json()["bearer_token"])


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


if __name__ == "__main__":
    main()
