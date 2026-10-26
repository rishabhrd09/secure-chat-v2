# Project scope: the smallest credible secure-chat portfolio

> Historical: the scope of v1, written before v2. The current plan is [V2_ROADMAP.md](V2_ROADMAP.md).

## The portfolio statement

> I refactored a college TLS/STARTTLS chat assignment into a focused secure-product engineering project. The result combines a Python/FastAPI ciphertext relay, an explicitly educational client-side E2EE protocol, TLS 1.3/mTLS fundamentals, authorization and replay defenses, a threat model, tests, and security-oriented CI. I deliberately separated demonstrable security engineering from unsupported production cryptography claims.

## Version-one outcome

Version one supports two independently registered devices:

1. each device generates separate X25519 and Ed25519 keys locally;
2. only the signed public bundle is uploaded;
3. the initiator signs an ephemeral X25519 session-init;
4. both sides derive the same root secret locally and use HKDF for directional chain keys;
5. each message advances a one-way KDF chain and receives a unique AES-GCM key;
6. the API authenticates the sending device, stores an opaque envelope, and exposes it only to the addressed device;
7. the receiver decrypts locally, rejects tampering/replay, and acknowledges the envelope;
8. tests prove the intended properties and document the limitations.

## Included because it produces strong hiring evidence

| Capability | Evidence in this repository |
|---|---|
| Python engineering | typed modules, FastAPI, SQLAlchemy, CLI, tests, packaging |
| Network foundations | TCP framing and a separate TLS 1.3/mTLS lab |
| Cryptography foundations | X25519, Ed25519, HKDF, HMAC KDF chain, AES-GCM, AAD |
| Product Security | assets/adversaries/trust boundaries, explicit claims and non-goals |
| Application Security | bearer-token auth, sender binding, BOLA tests, rate limits, safe validation |
| Real-time security | one-time WebSocket tickets and Origin allowlisting |
| Secure SDLC | pytest, Ruff, mypy, Bandit, dependency audit, security policy |
| Communication | ADRs, architecture, attack demos, limitations, interview mapping |

## Deliberately excluded from version one

The advanced extension contains useful learning material, but combining all of it into one portfolio application creates a confused product story. Version one therefore excludes:

- NIDS/ML detection pipelines;
- post-quantum demonstrations;
- broad AES/RSA/hash teaching utilities;
- group messaging, attachments, encrypted backups, and server-side search;
- full account recovery and multi-device accounts;
- Kubernetes, Terraform, Redis, and a multi-cloud deployment;
- a custom Double Ratchet or a claim of Signal compatibility.

These topics can remain separate learning repositories or later milestones. They should not dilute the secure-chat core.

## Two honest security tracks

### Track A — this repository

A Python-only educational implementation that demonstrates real primitives and defensive state handling. It is suitable for learning, interviews, and a controlled portfolio demo.

### Track B — later production-credible integration

Keep the FastAPI relay, authorization model, threat model, tests, and operational controls. Replace the educational client protocol with a supported client using a reviewed secure-messaging implementation. The official `libsignal` repository currently exposes Java, Swift, and TypeScript APIs over a Rust implementation, not an official Python API.

## Definition of done

Version one is complete when:

- all tests pass from a clean environment;
- the relay database contains no message plaintext or client private key;
- a second device cannot read or acknowledge another device's message;
- bit-flipped ciphertext fails authentication without advancing receive state;
- duplicate envelopes are idempotent and conflicting counters are rejected;
- WebSocket tickets are short-lived and single-use, and an unapproved Origin is denied;
- the TLS lab verifies the private CA, hostname, client certificate, TLS version, and strict downgrade policy;
- the README and demo never describe the project as audited or production Signal.
