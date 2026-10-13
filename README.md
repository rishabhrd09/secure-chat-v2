# Secure Chat v2

An end-to-end-encrypted messaging relay and client in Python, built and secured the way a product-security team would secure a real product. It has a threat model, decision records, a "what happens if each part is compromised" analysis, and an attack test for every security claim.

> **Security claim:** this is a learning and portfolio implementation. It is not an audited messenger and not Signal-compatible. The session protocol is educational: no X3DH/PQXDH, no full Double Ratchet, and no forward secrecy for the responder yet. A production messenger should integrate a reviewed protocol library on the client. See [security claims and limitations](docs/SECURITY_CLAIMS_AND_LIMITATIONS.md).

## Status

**Phase 0 of the [v2 roadmap](docs/V2_ROADMAP.md) is complete.** The five gaps v1 documented are fixed. Each fix has a test that failed on v1 and passes now, plus an architecture decision record (ADR). CI runs ruff, mypy, pytest, bandit and pip-audit; all pass, with no known vulnerable dependencies.

| v1 gap | v2 behaviour | Evidence |
|---|---|---|
| One malformed envelope from any device blocked the recipient's inbox forever | Bad messages are quarantined without content and acked as rejected; the real messages arrive; peers with changed keys are held for verification | `tests/test_poison_messages.py`, [ADR-007](docs/adr/007-quarantine-poison-messages.md) |
| Private keys, token and chain keys stored as plaintext JSON | State sealed with AES-256-GCM under an Argon2id-derived key; the header is authenticated; `migrate-state` encrypts old files | `tests/test_state_encryption.py`, [ADR-008](docs/adr/008-encrypt-local-state-at-rest.md) |
| WebSocket ticket in the URL query string (leaks into logs) | Ticket only accepted in the first frame, with an auth timeout | `tests/test_websocket.py`, [ADR-009](docs/adr/009-websocket-ticket-in-first-frame.md) |
| The relay kept every ciphertext forever | Content is purged on ack, and undelivered ciphertext expires; retries stay idempotent through an envelope digest | `tests/test_retention.py`, [ADR-006](docs/adr/006-purge-ciphertext-after-delivery.md) |
| A `revoked` flag nothing could set | Self and operator revocation; peers see 410 and refuse the device; the device ID is reserved | `tests/test_revocation.py`, [ADR-010](docs/adr/010-device-revocation.md) |

## Architecture

```text
Alice CLI                          FastAPI relay                          Bob CLI
─────────                          ─────────────                          ───────
encrypted state file               public device bundles                 encrypted state file
(Argon2id → AES-256-GCM)           opaque envelopes until acked           quarantine for bad input
session + ratchet state            tombstones for idempotency             session + ratchet state
plaintext → AES-GCM ciphertext ──► authorization + queue ───────────────► ciphertext → plaintext
                                   purge on ack / TTL; revocation
                                   SQLite by default, PostgreSQL-ready

           HTTPS/WSS is still required around every client↔relay connection.
```

The relay is trusted for routing and authorization, never for plaintext. The optional TLS lab is kept separate: STARTTLS is useful for teaching downgrade attacks, but it is not the architecture of the main service.

## Quick start

Python 3.11 or newer is required.

```bash
python -m venv .venv
source .venv/bin/activate           # Windows: .venv\Scripts\activate
python -m pip install -e ".[dev]"
pytest
python scripts/demo_in_process.py   # self-contained Alice/Bob demo
```

## Using the CLI

Start the relay (API docs at `http://127.0.0.1:8000/docs`):

```bash
secure-chat-api
```

Each device's state file is encrypted. The CLI asks for a passphrase (at least 12 characters), or reads `SECURE_CHAT_PASSPHRASE` for scripts and demos. Create and register two devices:

```bash
secure-chat-client --state alice.json init alice-laptop
secure-chat-client --state alice.json register --server http://127.0.0.1:8000
secure-chat-client --state bob.json init bob-laptop
secure-chat-client --state bob.json register --server http://127.0.0.1:8000
```

Compare the safety number over a trusted channel before relying on a session:

```bash
secure-chat-client --state alice.json fingerprint bob-laptop
secure-chat-client --state bob.json fingerprint alice-laptop
```

Send, receive and inspect:

```bash
secure-chat-client --state alice.json send bob-laptop "Hello Bob"
secure-chat-client --state bob.json sync
secure-chat-client --state bob.json quarantine     # rejected messages; no content is kept
secure-chat-client --state bob.json status
```

Retire or report a device. Revocation is permanent:

```bash
secure-chat-client --state bob.json revoke --reason compromised --yes
```

To encrypt a state file created by v1:

```bash
secure-chat-client --state old.json migrate-state
```

## Real-time notifications

`POST /v1/ws-ticket` returns a single-use ticket that lasts 60 s. Connect to `/v1/ws` **without** credentials in the URL, then send `{"type": "auth", "ticket": "<ticket>"}` as the first frame within `SECURE_CHAT_WS_AUTH_TIMEOUT` seconds (default 5). The socket only carries `{"type": "message_available"}` hints; messages are always fetched over authenticated REST. The `Origin` header must be on `SECURE_CHAT_ALLOWED_ORIGINS`.

## Operator commands

These run against the relay database (`SECURE_CHAT_DATABASE_URL`):

```bash
secure-chat-admin purge                                    # expire undelivered ciphertext (30 d), drop old tombstones (90 d)
secure-chat-admin revoke-device bob-laptop --reason lost   # cut off a device its owner no longer holds
```

The v2 relay refuses to start on a v1 database, because the schema changed and there are no migrations yet. Back up the database and recreate it. Alembic migrations arrive with the deployment phase.

## Optional TLS 1.3 / mTLS lab

Generate a local CA and leaf certificates:

```bash
./tls_lab/pki/make_pki.sh
```

In terminal 1:

```bash
secure-chat-tls serve \
  --cert tls_lab/pki/out/bob.crt \
  --key tls_lab/pki/out/bob.key \
  --ca tls_lab/pki/out/root-ca.crt
```

In terminal 2:

```bash
secure-chat-tls connect \
  --connect-host 127.0.0.1 \
  --server-name bob.local \
  --cert tls_lab/pki/out/alice.crt \
  --key tls_lab/pki/out/alice.key \
  --ca tls_lab/pki/out/root-ca.crt
```

The client validates Bob's SAN, both sides require certificates from the private CA, and TLS is pinned to 1.3. The local downgrade mode exists only to show why a strict client must abort when STARTTLS is refused.

## Security-relevant tests

**Crypto core**
- signed bundles and symmetric safety numbers;
- authenticated session setup and key separation;
- a fresh key per message;
- out-of-order delivery within `MAX_SKIP`;
- replay and tamper rejection without state advancement.

**Relay**
- sender binding, and BOLA-safe inbox and ack;
- idempotency, conflicting counters rejected;
- ciphertext purged on ack, and retries idempotent after the purge;
- validated rejection dispositions;
- TTL purge;
- v1-schema guard.

**Client**
- a 150-message junk flood does not block sync;
- forged ciphertext with a valid session-init is quarantined, and no half-built session is kept;
- replays planted by a malicious relay are never shown twice;
- a key change holds messages without blocking others;
- quarantine records contain no content.

**State file**
- no secret at rest;
- wrong passphrase refused, and tampering detected (header, ciphertext, KDF downgrade);
- bounded KDF parameters;
- v1 migration;
- passphrase policy.

**WebSocket**
- a ticket in the URL is refused;
- first-frame auth;
- single-use tickets and Origin checks;
- auth timeout and malformed frames.

**Revocation**
- self and operator revocation;
- 410 for peers;
- queued ciphertext purged;
- the ID cannot be reclaimed;
- client handling of revoked peers.

**TLS lab**
- TCP framing, TLS 1.3 mutual authentication, hostname validation, strict downgrade abort.

## Repository map

```text
src/secure_chat_foundation/
├── api/              FastAPI relay: routes, models, auth, rate limiting, WSS tickets,
│                     retention (purge), revocation, operator CLI (secure-chat-admin)
├── client/           CLI, relay client, encrypted state file, quarantine
├── crypto/           identity, HKDF, symmetric ratchet, AES-GCM sessions
├── tls_lab/          optional TCP framing + TLS 1.3/mTLS learning lab
└── dispositions.py   delivery/rejection vocabulary shared by relay and client

tests/                attack and behaviour tests (in-process relay + real CLI code)
scripts/              deterministic portfolio demo
docs/                 threat model, claims, roadmap, ADRs 001–011
.github/workflows/     tests and security-oriented CI
```

## Documentation order

1. [`docs/DIAGRAMS.md`](docs/DIAGRAMS.md): the whole system in nine diagrams
2. [`docs/V2_ROADMAP.md`](docs/V2_ROADMAP.md): plan and Phase 0 evidence
3. [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md): including the "what if X is compromised" table
4. [`docs/SECURITY_CLAIMS_AND_LIMITATIONS.md`](docs/SECURITY_CLAIMS_AND_LIMITATIONS.md)
5. [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
6. [`docs/adr/`](docs/adr/): decisions 001–011, including [ADR-011](docs/adr/011-thesis-anonymous-credential-lessons.md) on the M.Tech thesis
7. [`docs/LEGACY_AUDIT.md`](docs/LEGACY_AUDIT.md) and [`REFACTOR_SUMMARY.md`](REFACTOR_SUMMARY.md): how v1 came from the 2022 college project
8. [`CHANGELOG.md`](CHANGELOG.md)

## License

MIT. This license does not imply a security warranty or audit.
