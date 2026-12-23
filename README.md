# Secure Chat v2

An end-to-end-encrypted messaging relay and client in Python, built and secured the way a product-security team would secure a real product. It has a threat model, decision records, a "what happens if each part is compromised" analysis, and an attack test for every security claim.

> **Security claim:** this is a learning and portfolio implementation. It is not an audited messenger and not Signal-compatible. The session protocol is educational: no X3DH/PQXDH, no full Double Ratchet, and no forward secrecy for the responder yet. A production messenger should integrate a reviewed protocol library on the client. See [security claims and limitations](docs/SECURITY_CLAIMS_AND_LIMITATIONS.md).

## See it in action

![The demo in a terminal. Alice and Bob chat, then Mallory tries nine attacks. Each one ends with a green STOPPED.](docs/demo.gif)

This is the real relay and the real client. Alice and Bob chat, Mallory tries nine attacks, and each one fails. Try it yourself: it needs no account and no key, only Python 3.11 or newer (`python3 --version`; the one that comes with macOS is older).

```bash
git clone https://github.com/rishabhrd09/secure-chat-v2 && cd secure-chat-v2
python3 -m venv .venv && source .venv/bin/activate    # Windows: .venv\Scripts\activate
python -m pip install -e ".[server]"
python scripts/demo.py                                # --step shows one attack at a time
```

The demo checks itself: if an attack works, it says so and stops with an error. CI runs it on Linux and Windows for every change. What stops each attack, with the code and the test, is in the [ten-minute walkthrough](docs/DEMO_SCRIPT.md).

## Status

**Phase 1 of the [v2 roadmap](docs/V2_ROADMAP.md) is built and rehearsed:** the relay is production-hardened and has a complete AWS deployment (Terraform, Caddy, PostgreSQL), a CI pipeline that rehearses that stack on every push to main and every pull request, and a runbook. The first live deploy needs only an AWS account and a DuckDNS name: follow [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md).

| Phase 1 control | Evidence |
|---|---|
| TLS 1.3 only, hybrid post-quantum key exchange (X25519MLKEM768) preferred, HSTS | `scripts/smoke_test.py`; `openssl s_client` in the [lab](docs/HANDS_ON_LAB.md) |
| The relay refuses unsafe production settings at startup | `tests/test_config.py`; CI image job |
| Invite-only registration; only members can read the key directory | `tests/test_hardening.py`, `tests/test_api.py`, [ADR-013](docs/adr/013-invite-only-registration.md) |
| Alembic migrations, and a relay database role that cannot change the schema | `tests/test_migrations.py` (SQLite and PostgreSQL), rehearsal gate, [ADR-014](docs/adr/014-migrations-and-least-privilege-database-roles.md) |
| The relay has no route to the internet, a read-only root and no capabilities; no SSH on the host | Rehearsal gate, `deploy/terraform/`, [ADR-012](docs/adr/012-single-host-aws-deployment.md) |
| No secret or bearer token in any log | Rehearsal gate (it caught Caddy logging the invite header) |
| No secret in any commit | gitleaks over the whole history in CI; it fails if it scans nothing |
| No function too complex to review | Ruff's mccabe check (at most 10 paths per function) in CI |
| Verified backups, and a restore drill | `deploy/rehearse.sh` |
| Hash-locked packages and tools; digest-pinned images, scanned on both platforms and signed; SHA-pinned actions | `.github/workflows/` |

**Phase 0 is complete.** The five gaps v1 documented are fixed. Each fix has a test that failed on v1 and passes now, plus an architecture decision record (ADR). CI runs ruff, mypy, pytest, bandit and pip-audit; all pass, with no known vulnerable dependencies.

| v1 gap | v2 behaviour | Evidence |
|---|---|---|
| One malformed envelope from any device blocked the recipient's inbox forever | Bad messages are quarantined without content and acked as rejected; the real messages arrive; peers with changed keys are held for verification | `tests/test_poison_messages.py`, [ADR-007](docs/adr/007-quarantine-poison-messages.md) |
| Private keys, token and chain keys stored as plaintext JSON | State sealed with AES-256-GCM under an Argon2id-derived key; the header is authenticated; plaintext files are refused | `tests/test_state_encryption.py`, [ADR-008](docs/adr/008-encrypt-local-state-at-rest.md) |
| WebSocket ticket in the URL query string (leaks into logs) | Ticket only accepted in the first frame, with an auth timeout | `tests/test_websocket.py`, [ADR-009](docs/adr/009-websocket-ticket-in-first-frame.md) |
| The relay kept every ciphertext forever | Content is purged on ack, and undelivered ciphertext expires; a sender's queue is limited; retries stay idempotent through an envelope digest | `tests/test_retention.py`, [ADR-006](docs/adr/006-purge-ciphertext-after-delivery.md) |
| A `revoked` flag nothing could set | Self and operator revocation; peers see 410 and refuse the device; the device ID is reserved | `tests/test_revocation.py`, [ADR-010](docs/adr/010-device-revocation.md) |

## Architecture

```text
Alice CLI                          Caddy → FastAPI relay                  Bob CLI
─────────                          ─────────────────────                  ───────
encrypted state file               TLS 1.3, hybrid PQ key exchange        encrypted state file
(Argon2id → AES-256-GCM)           invite-only, members-only directory    quarantine for bad input
session + ratchet state            opaque envelopes until acked           session + ratchet state
plaintext → AES-GCM ciphertext ──► authorization + queue ───────────────► ciphertext → plaintext
                                   purge on ack / TTL; revocation
                                   PostgreSQL (SQLite in development)
```

The relay is trusted for routing and authorization, never for plaintext. The optional TLS lab is kept separate: STARTTLS is useful for teaching downgrade attacks, but it is not the architecture of the main service.

## Quick start

Python 3.11 or newer is required.

```bash
python -m venv .venv
source .venv/bin/activate           # Windows: .venv\Scripts\activate
python -m pip install -e ".[dev]"
pytest
python scripts/demo.py              # Alice, Bob and nine attacks
make test-postgres                  # the same suite on PostgreSQL 17 (Docker)
./deploy/rehearse.sh                # the production stack locally: TLS, smoke test, restore drill
```

To learn the system by testing and attacking it, work through the [hands-on lab](docs/HANDS_ON_LAB.md).

## Using the client

To chat through a relay that someone else runs, you need only the client. With Python 3.11 or newer and Git on your machine, [pipx](https://pipx.pypa.io) installs it without a copy of this repository:

```bash
pipx install "git+https://github.com/rishabhrd09/secure-chat-v2"
```

To get exactly the version you were told to use, add `@` and its commit to the address. The relay's own dependencies are the optional `server` extra, which the quick start above includes.

To try both sides on one machine, start a relay (API docs at `http://localhost:8000/docs`):

```bash
secure-chat-api
```

Each device's state file is encrypted. The client asks for a passphrase (at least 12 characters), or reads `SECURE_CHAT_PASSPHRASE` for scripts and demos. If the relay is invite-only (every production relay is), `register` reads `SECURE_CHAT_INVITE_TOKEN` or asks for the token. The client refuses to send credentials over plain HTTP, except to localhost. A device name has 3 to 64 lower-case letters, digits, dots, dashes or underscores. Create and register two devices:

```bash
secure-chat-client --state alice.json init alice-laptop
secure-chat-client --state alice.json register --server http://localhost:8000
secure-chat-client --state bob.json init bob-laptop
secure-chat-client --state bob.json register --server http://localhost:8000
```

Compare the safety number over a trusted channel before relying on a session:

```bash
secure-chat-client --state alice.json fingerprint bob-laptop
secure-chat-client --state bob.json fingerprint alice-laptop
```

If someone's keys change later, `send` stops, and `sync` holds their messages. Compare the new number with them first; then `fingerprint --accept-key-change` accepts the new keys. No other command does.

Send, receive and inspect:

```bash
secure-chat-client --state alice.json send bob-laptop               # asks for the message
secure-chat-client --state alice.json send bob-laptop "Hello Bob"   # stays in your shell history
secure-chat-client --state bob.json sync                            # shows what is waiting
secure-chat-client --state bob.json listen                          # the same, then new messages as they arrive
secure-chat-client --state bob.json quarantine                      # rejected messages; no content is kept
secure-chat-client --state bob.json status
```

Messages wait 30 days. If the first one of a conversation expires, the others cannot be opened, and `sync` tells the reader to ask for a fresh start:

```bash
secure-chat-client --state alice.json send bob-laptop --new-session
```

Retire or report a device. Revocation is permanent:

```bash
secure-chat-client --state bob.json revoke --reason compromised --yes
```

## Real-time notifications

`POST /v1/ws-ticket` returns a single-use ticket that lasts 60 s. Connect to `/v1/ws` **without** credentials in the URL, then send `{"type": "auth", "ticket": "<ticket>"}` as the first frame within `SECURE_CHAT_WS_AUTH_TIMEOUT` seconds (default 5). The socket only carries `{"type": "message_available"}` hints; messages are always fetched over authenticated REST. The `Origin` header must be on `SECURE_CHAT_ALLOWED_ORIGINS`. `secure-chat-client listen` does all of this.

## Operator commands

These run against the relay database (`SECURE_CHAT_DATABASE_URL`):

```bash
secure-chat-admin migrate                                  # create or upgrade the schema (Alembic)
secure-chat-admin purge                                    # expire undelivered ciphertext (30 d), drop old tombstones (90 d)
secure-chat-admin revoke-device bob-laptop --reason lost   # cut off a device its owner no longer holds
```

The relay also runs the purge itself every hour. In development it migrates on startup. In production `migrate` runs as a separate step under a role that owns the schema, while the relay only checks the revision. A database created before migrations existed (v1 or v2.0.0a0) is refused; back it up and recreate it.

## Deploying

[`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) takes the relay to `https://yourname.duckdns.org` on AWS in seven steps, at about US$15 a month. It covers costs, the runbook (deploy, rotate, revoke, backup and restore, incident response) and teardown. Rehearse the whole stack locally first with `./deploy/rehearse.sh`.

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
- out-of-order delivery within `MAX_SKIP`, and a cap on the keys kept for it;
- envelopes and session starts meant for another device or session refused;
- replay and tamper rejection without state advancement.

**Relay**
- sender binding, and BOLA-safe inbox and ack (another device's message looks missing: 404);
- every envelope field format- and length-checked, so bad input is a 422, never a crash;
- idempotency, conflicting counters rejected;
- ciphertext purged on ack, and retries idempotent after the purge;
- validated rejection dispositions;
- TTL purge, in batches that never load a message;
- limits on undelivered messages, active devices, requests per device and failed sign-ins;
- one damaged row does not block an inbox;
- v1-schema guard.

**Client**
- a 150-message junk flood does not block sync;
- forged ciphertext with a valid session-init is quarantined, and no half-built session is kept;
- replays planted by a malicious relay are never shown twice;
- a key change holds messages without blocking others;
- quarantine records contain no content;
- escape codes and line breaks in a message cannot act on the terminal or imitate another sender;
- new keys are accepted only by the command that shows the new safety number;
- two commands at once do not undo each other;
- messages survive an outage, a flooded inbox is read to the end, and gaps are reported;
- a conversation recovers after its messages expired.

**State file**
- no secret at rest;
- wrong passphrase refused, and tampering detected (header, ciphertext, KDF downgrade);
- bounded KDF parameters;
- plaintext and damaged files refused;
- passphrase policy.

**WebSocket**
- a ticket in the URL is refused, used up and never logged;
- first-frame auth;
- single-use tickets and Origin checks;
- auth timeout and malformed frames.

**Revocation**
- self and operator revocation, which holds even if the clean-up fails;
- 410 for peers;
- messages queued to and from the device purged;
- the ID cannot be reclaimed;
- client handling of revoked peers.

**Production hardening (Phase 1)**
- unsafe production settings refused at startup; secrets read from files and kept out of `repr`;
- invite-only registration, checked before the body is read, rate-limited and audited;
- a members-only key directory;
- request IDs, JSON access and audit logs without secrets; body limits for declared and chunked bodies;
- bounded in-memory state (rate-limit windows, sockets per device, slow readers), and inbox pages bounded by size;
- migrations diffed against the models on SQLite and PostgreSQL;
- the client refuses plain HTTP to remote hosts.

**Deployed stack (`deploy/rehearse.sh`, in CI)**
- end-to-end checks through Caddy, covering every endpoint and its main error responses: TLS, headers, invite-only, the key directory, WSS rules, BOLA, spoofing, idempotency, paging, the E2EE round trip, revocation;
- isolation and database least privilege; a backup and restore drill that compares every table; an invite-token rotation; no secrets in any log.

**TLS lab**
- TCP framing, TLS 1.3 mutual authentication, hostname validation, strict downgrade abort.

## Repository map

```text
src/secure_chat_foundation/
├── api/              FastAPI relay: app assembly, middleware, dependencies, models,
│   │                 auth, rate limiting, WSS tickets, delivery, registration,
│   │                 retention (purge), revocation, audit, JSON logs,
│   │                 operator CLI (secure-chat-admin)
│   ├── routers/      the routes: health, devices, messages, notifications
│   └── migrations/   Alembic schema migrations
├── client/           CLI, relay client, live messages, encrypted state file, quarantine,
│                     safe terminal output
├── crypto/           identity, HKDF, symmetric ratchet, AES-GCM sessions
├── tls_lab/          optional TCP framing + TLS 1.3/mTLS learning lab
├── config.py         settings, secrets from files, production safety checks
├── dispositions.py   delivery/rejection vocabulary shared by relay and client
└── wire.py           what both sides must agree on (invite header, loopback hosts, device names)

tests/                attack and behaviour tests (in-process relay + real CLI code)
scripts/              the demo with nine attacks; end-to-end checks against a live relay
deploy/               Compose stack, Caddyfile, host scripts, systemd units,
│                     local rehearsal (rehearse.sh)
└── terraform/        AWS: VPC, EC2, IAM, KMS, S3, SSM, ECR
requirements/         hash-pinned lock files: the image, its build, the tools CI runs
docs/                 deployment guide, hands-on lab, threat model, claims,
                      roadmap, diagrams, ADRs 001–015
.github/              CI, release (sign + SBOM), CodeQL, Dependabot
```

## Documentation order

1. [`docs/DIAGRAMS.md`](docs/DIAGRAMS.md): the whole system in eleven diagrams
2. [`docs/HANDS_ON_LAB.md`](docs/HANDS_ON_LAB.md): understand, test and attack it yourself
3. [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md): deploy to AWS, and the operations runbook
4. [`docs/V2_ROADMAP.md`](docs/V2_ROADMAP.md): plan, plus Phase 0 and Phase 1 evidence
5. [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md): including the "what if X is compromised" tables for the application and the deployment
6. [`docs/SECURITY_CLAIMS_AND_LIMITATIONS.md`](docs/SECURITY_CLAIMS_AND_LIMITATIONS.md)
7. [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
8. [`docs/adr/`](docs/adr/): decisions 001–015, including [ADR-011](docs/adr/011-thesis-anonymous-credential-lessons.md) on the M.Tech thesis and ADRs 012–014 on the deployment
9. [`docs/LEGACY_AUDIT.md`](docs/LEGACY_AUDIT.md): how v1 came from the 2022 college project
10. [`docs/SECURITY_REVIEW.md`](docs/SECURITY_REVIEW.md): a full review of December 2026, what it found, and what changed
11. [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md): the project in ten minutes
12. [`CHANGELOG.md`](CHANGELOG.md)

## License

MIT. This license does not imply a security warranty or audit.
