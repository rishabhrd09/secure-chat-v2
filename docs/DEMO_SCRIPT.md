# Ten-minute portfolio demo

## Minute 0–1: problem and scope

“This began as a college TCP/STARTTLS chat with downgrade and forged-certificate attacks. I kept the learning goal but separated the modern product from the attack lab.”

Show `docs/LEGACY_AUDIT.md` and state the three biggest defects: TCP framing, disabled hostname validation, and default cleartext fallback.

## Minute 1–3: architecture

Show `docs/ARCHITECTURE.md`.

Say: “The relay is trusted for routing and authorization, not plaintext. TLS protects client-to-service transport; E2EE protects content from the service.”

## Minute 3–5: working flow

Run:

```bash
python scripts/demo_in_process.py
```

Point out:

- signed public identities;
- locally derived shared root;
- unique message key;
- ciphertext-only database row;
- Bob's local decryption;
- separate Bob→Alice chain.

## Minute 5–7: attack evidence

Run selected tests:

```bash
pytest -q tests/test_crypto.py::test_tamper_does_not_advance_receive_state
pytest -q tests/test_crypto.py::test_replay_is_rejected
pytest -q tests/test_api.py::test_message_delivery_idempotency_and_bola_protection
pytest -q tests/test_api.py::test_websocket_origin_and_single_use_ticket
```

Explain the security invariant each test protects.

## Minute 7–8: TLS lab

Show the context builders and tests. Explain CA chain validation, SAN/hostname checking, mutual authentication, TLS 1.3 pinning, and strict downgrade abort.

## Minute 8–9: secure SDLC

Show `.github/workflows/ci.yml`, `SECURITY.md`, and the threat model. Explain that Product Security is not only cryptography—it is repeatable review and verification.

## Minute 9–10: limitations and next step

Say clearly:

“This protocol is educational. It lacks asynchronous prekeys, a DH ratchet, post-compromise security, account recovery, and OS-backed key storage. The production path is to keep the service controls and replace the client cryptographic adapter with a reviewed implementation.”

That statement increases credibility; it does not weaken the project.
