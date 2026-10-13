# Secure Chat Foundation

A focused Python portfolio project for a software engineer moving into **Product Security, Application Security, Security Automation, or security-focused backend engineering**.

The repository intentionally does **less, but does it coherently**:

- a FastAPI relay that stores and transports **opaque ciphertext**;
- an educational Python client demonstrating authenticated X25519 session establishment, HKDF key separation, a one-way per-message KDF chain, AES-GCM, replay rejection, and bounded out-of-order delivery;
- object-level authorization, idempotency, rate limits, audit events, and one-time WebSocket tickets;
- a separate TLS 1.3/mTLS lab refactored from the college STARTTLS assignment;
- a threat model, secure-design decisions, tests, CI security checks, limitations, and an interview-ready implementation roadmap.

> **Security claim:** this is a learning and portfolio implementation, not an audited messenger and not Signal-compatible. The educational session protocol does not implement X3DH/PQXDH or the full Double Ratchet. A production messenger should integrate a reviewed protocol library on the client.

## Why this scope is stronger than a giant “security lab” repository

A recruiter can understand the project in thirty seconds:

1. Alice encrypts on her device.
2. The Python service authenticates devices and routes ciphertext but cannot read the message.
3. Bob alone derives the matching message key and decrypts locally.
4. Tests demonstrate tamper detection, replay rejection, BOLA prevention, WebSocket origin checks, certificate validation, and downgrade refusal.
5. The documentation states exactly what is protected and what is not.

That story maps more directly to Product Security work than unrelated NIDS, post-quantum, malware, and broad cryptography demonstrations bundled into one repository.

## Architecture

```text
Alice CLI                         FastAPI relay                         Bob CLI
─────────                         ─────────────                         ───────
private identity keys             public device bundles                private identity keys
session + ratchet state           opaque encrypted envelopes          session + ratchet state
plaintext → AES-GCM ciphertext ─► authorization + queue ─────────────► ciphertext → plaintext
                                  SQLite by default
                                  PostgreSQL-ready

          HTTPS/WSS is still required around every client↔relay connection.
```

The optional TLS lab is separate because STARTTLS is useful for teaching downgrade attacks, but it is not the architecture of the main secure-chat service.

## Quick start

Python 3.11 or newer is required.

```bash
python -m venv .venv
source .venv/bin/activate           # Windows: .venv\Scripts\activate
python -m pip install -e ".[dev]"
pytest
```

Run the self-contained demo:

```bash
python scripts/demo_in_process.py
```

Run the relay:

```bash
secure-chat-api
# API docs: http://127.0.0.1:8000/docs
```

Create two local devices in separate terminals/directories:

```bash
secure-chat-client --state alice.json init alice-laptop
secure-chat-client --state alice.json register --server http://127.0.0.1:8000

secure-chat-client --state bob.json init bob-laptop
secure-chat-client --state bob.json register --server http://127.0.0.1:8000
```

Compare the safety number before trusting the first session:

```bash
secure-chat-client --state alice.json fingerprint bob-laptop
secure-chat-client --state bob.json fingerprint alice-laptop
```

Send and receive:

```bash
secure-chat-client --state alice.json send bob-laptop "Hello Bob"
secure-chat-client --state bob.json sync
secure-chat-client --state bob.json send alice-laptop "Hello Alice"
secure-chat-client --state alice.json sync
```

Local state files contain private key material and are git-ignored. They use mode `0600` where the operating system supports it; that is not a substitute for an OS-backed keystore.

## Optional TLS 1.3 / mTLS lab

Generate a local CA and leaf certificates:

```bash
./tls_lab/pki/make_pki.sh
```

Terminal 1:

```bash
secure-chat-tls serve \
  --cert tls_lab/pki/out/bob.crt \
  --key tls_lab/pki/out/bob.key \
  --ca tls_lab/pki/out/root-ca.crt
```

Terminal 2:

```bash
secure-chat-tls connect \
  --connect-host 127.0.0.1 \
  --server-name bob.local \
  --cert tls_lab/pki/out/alice.crt \
  --key tls_lab/pki/out/alice.key \
  --ca tls_lab/pki/out/root-ca.crt
```

The client validates Bob's SAN, both sides require certificates from the private CA, and TLS is pinned to 1.3. The local downgrade mode exists only to demonstrate why a strict client must abort when STARTTLS is refused.

## Security-relevant tests

The current suite covers:

- signed public bundles and symmetric safety numbers;
- authenticated session setup and bidirectional key separation;
- a new KDF-derived key for every message;
- out-of-order delivery within `MAX_SKIP`;
- replay rejection;
- tamper rejection without ratchet-state advancement;
- server-side idempotency and conflicting-counter rejection;
- sender binding and BOLA-safe inbox/ack authorization;
- WebSocket origin validation and single-use tickets;
- TCP length-prefix framing;
- TLS 1.3 mutual authentication, hostname validation, and strict downgrade abort.

## Repository map

```text
src/secure_chat_foundation/
├── api/              FastAPI routes, models, auth, rate limiting, WSS tickets
├── client/           CLI, relay client, local state and crash-safe outbox
├── crypto/           identity, HKDF, symmetric ratchet, AES-GCM sessions
└── tls_lab/          optional TCP framing + TLS 1.3/mTLS learning lab

tests/                security and correctness tests
scripts/              deterministic portfolio demo
docs/                 threat model, audit, architecture, roadmap, ADRs
.github/workflows/     tests and security-oriented CI
```

## What is deliberately deferred

- user accounts, passwords, passkeys, and account recovery;
- multiple devices per account;
- asynchronous signed prekeys;
- full Double Ratchet and post-compromise security;
- attachments, groups, backups, push notifications, and key transparency;
- Redis, Kubernetes, Terraform, NIDS, and post-quantum experiments.

These are valid later phases, but including them in version one would obscure the core engineering and make security claims harder to verify.

## Documentation order

1. [`REFACTOR_SUMMARY.md`](REFACTOR_SUMMARY.md)
2. [`docs/PROJECT_SCOPE.md`](docs/PROJECT_SCOPE.md)
3. [`docs/LEGACY_AUDIT.md`](docs/LEGACY_AUDIT.md)
4. [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
5. [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)
6. [`docs/SECURITY_CLAIMS_AND_LIMITATIONS.md`](docs/SECURITY_CLAIMS_AND_LIMITATIONS.md)
7. [`docs/IMPLEMENTATION_ROADMAP.md`](docs/IMPLEMENTATION_ROADMAP.md)
8. [`docs/JOB_ALIGNMENT.md`](docs/JOB_ALIGNMENT.md)
9. [`project_blueprint.html`](project_blueprint.html)

## License

MIT. This license does not imply a security warranty or audit.
