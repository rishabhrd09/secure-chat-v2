# Ten-minute portfolio demo

## Minute 0–1: problem and scope

“This began as a college TCP/STARTTLS chat with downgrade and forged-certificate attacks. I kept the learning goal but separated the modern product from the attack lab.”

Show `docs/LEGACY_AUDIT.md` and state the three biggest defects: TCP framing, disabled hostname validation, and default cleartext fallback.

## Minute 1–2: architecture

Show `docs/ARCHITECTURE.md`.

Say: “The relay is trusted for routing and authorization, not plaintext. TLS protects client-to-service transport; E2EE protects content from the service.”

## Minute 2–6: nine attacks, live

[Install the project](../README.md#see-it-in-action) and try this once before you show it:

```bash
python scripts/demo.py --step
```

It starts the real relay and runs the real client. Enter shows the next attack. For each one, say what Mallory wants, and what stops it:

| Attack | What stops it | Code | Test |
|---|---|---|---|
| 1 | Messages are encrypted on Alice's device. The relay stores only a hash of each token, and it deletes the content on delivery. | [`crypto/session.py`](../src/secure_chat_foundation/crypto/session.py), [`api/auth.py`](../src/secure_chat_foundation/api/auth.py), [`api/retention.py`](../src/secure_chat_foundation/api/retention.py) | [`test_ciphertext_is_purged_after_delivery`](../tests/test_retention.py) |
| 2 | AES-GCM authenticates every message. The client moves its keys forward only after that check, so a bad message cannot block the next good one. | [`crypto/session.py`](../src/secure_chat_foundation/crypto/session.py), [`crypto/ratchet.py`](../src/secure_chat_foundation/crypto/ratchet.py) | [`test_tamper_does_not_advance_receive_state`](../tests/test_crypto.py) |
| 3 | The client remembers which messages it has shown. A message key also works only once. | [`client/cli.py`](../src/secure_chat_foundation/client/cli.py), [`crypto/ratchet.py`](../src/secure_chat_foundation/crypto/ratchet.py) | [`test_replay_planted_by_a_malicious_relay_is_never_shown_twice`](../tests/test_poison_messages.py) |
| 4 | Only the recipient may remove a message. Everybody else gets the same 404 as for a number that does not exist, so nobody can find out which ones do. | [`api/routers/messages.py`](../src/secure_chat_foundation/api/routers/messages.py) | [`test_message_delivery_idempotency_and_bola_protection`](../tests/test_api.py) |
| 5 | The sender named in a message must be the device that signed in. | [`api/delivery.py`](../src/secure_chat_foundation/api/delivery.py) | [`test_sender_is_bound_to_authenticated_device`](../tests/test_api.py) |
| 6 | The client keeps a device's keys from the first contact on, and never replaces them silently. | [`client/cli.py`](../src/secure_chat_foundation/client/cli.py) | [`test_a_changed_key_stops_the_message_and_shows_what_to_compare`](../tests/test_client_flow.py) |
| 7 | Control characters are shown as text. Every line after the first is indented, so none can pass for a message from somebody else. | [`client/terminal.py`](../src/secure_chat_foundation/client/terminal.py) | [`test_a_line_break_cannot_start_a_line_from_somebody_else`](../tests/test_terminal.py) |
| 8 | The files are encrypted with a key derived from the passphrase (Argon2id). The operator can revoke a device that its owner no longer holds. | [`client/store.py`](../src/secure_chat_foundation/client/store.py), [`api/admin.py`](../src/secure_chat_foundation/api/admin.py) | [`test_operator_can_revoke_a_lost_device`](../tests/test_revocation.py) |
| 9 | Failed sign-ins are counted by address, and refused after 120 in a minute. | [`api/dependencies.py`](../src/secure_chat_foundation/api/dependencies.py), [`api/rate_limit.py`](../src/secure_chat_foundation/api/rate_limit.py) | [`test_an_address_that_keeps_failing_to_sign_in_is_refused_without_a_lookup`](../tests/test_limits.py) |

Say these two limits before anybody asks:

- The relay still sees who writes to whom, and when.
- At first contact there is no earlier key to compare with. Only the safety number helps then, which is why the demo starts with it.

## Minute 6–7: switch one protection off

A demo that cannot fail proves nothing. In `src/secure_chat_foundation/api/routers/messages.py`, cut this line down to `if row is None:`

```python
    if row is None or row.recipient_device_id != device.id:
```

Run `python scripts/demo.py` again. It stops at attack 4 with `THE ATTACK WORKED`: Mallory has removed a message that was meant for Bob. The test from the table fails too. Undo the change with `git checkout -- src/secure_chat_foundation/api/routers/messages.py`.

Then show the “what if it's compromised” table in `docs/THREAT_MODEL.md`. Five of the gaps were real in v1: the [README](../README.md#status) lists them, each with a test that failed on v1.

## Minute 7–8: TLS lab

Show the context builders and tests. Explain CA chain validation, SAN/hostname checking, mutual authentication, TLS 1.3 pinning, and strict downgrade abort.

## Minute 8–9: secure SDLC

Show `.github/workflows/ci.yml`, `SECURITY.md`, and the threat model. Explain that Product Security is not only cryptography—it is repeatable review and verification.

## Minute 9–10: limitations and next step

Say clearly:

“This protocol is educational. It lacks asynchronous prekeys, a DH ratchet, responder forward secrecy, post-compromise security, accounts and OS-backed key storage. Phase 0 closed the five gaps I had documented myself; the roadmap covers the rest. The production path is to keep the service controls and replace the client cryptographic adapter with a reviewed implementation.”

That statement increases credibility; it does not weaken the project.
