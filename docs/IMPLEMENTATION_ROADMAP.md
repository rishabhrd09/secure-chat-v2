# End-to-end implementation and learning roadmap (v1, historical)

> This is the original six-week v1 plan, kept for history. The current plan is [`V2_ROADMAP.md`](V2_ROADMAP.md).

The roadmap is intentionally six weeks. A long feature list is not the goal; credible evidence is.

## Week 1 — understand and audit

**Build output**

- preserve the original problem statement;
- write the legacy audit;
- draw the trust boundary;
- state security goals, non-goals, and attackers;
- run the advanced extension's tests and identify reusable pieces.

**Knowledge output**

- TCP is a stream, not a message transport;
- TLS authentication depends on CA trust plus hostname/SAN verification;
- STARTTLS fallback is an application-policy risk;
- TLS and E2EE protect different boundaries.

**Interview evidence**

Explain one concrete bug from the old code, its exploitability, and the refactoring decision.

## Week 2 — cryptographic core

**Build output**

- X25519 agreement keys and Ed25519 signing keys;
- signed public bundle;
- signed ephemeral session-init;
- HKDF root and directional chains;
- HMAC KDF chain;
- AES-GCM and AAD;
- safety number and key pinning.

**Tests**

- both parties derive matching state;
- directions use different chains;
- tampering fails;
- replay fails;
- out-of-order messages work within `MAX_SKIP`;
- state serialization resumes correctly.

**Interview evidence**

Explain why the raw ECDH result is not an AES key, why AAD is used, and why failed authentication must not mutate ratchet state.

## Week 3 — server-blind relay

**Build output**

- device registration and token digest;
- public bundle lookup;
- message queue, inbox, acknowledgement;
- sender binding and object-level authorization;
- idempotency and counter uniqueness;
- audit events and size/rate limits.

**Tests**

- Charlie cannot send as Alice;
- Charlie cannot fetch or ack Bob's message;
- retrying the same envelope is safe;
- reusing a counter with a new UUID is rejected;
- plaintext is absent from the server response/database.

**Interview evidence**

Explain BOLA, server-side idempotency, and why “encrypted payload” does not remove the need for authorization.

## Week 4 — real-time and failure handling

**Build output**

- one-time WebSocket tickets;
- Origin allowlist and a minimal notification vocabulary;
- crash-safe local outbox;
- processed-message IDs so an ack failure does not force decryption replay;
- safe local file permissions and clear keystore limitation.

**Tests**

- invalid Origin rejected;
- ticket cannot be reused;
- unsupported WebSocket action closes the connection;
- failed message POST can be retried with the same envelope.

**Interview evidence**

Explain CSWSH, why query tokens are short-lived/single-use, and why WebSocket connection authentication does not replace action-level authorization.

## Week 5 — TLS lab and secure SDLC

**Build output**

- generated P-256 private CA and Alice/Bob leaves;
- TLS 1.3-only mTLS contexts;
- hostname verification and length-prefixed framing;
- strict downgrade policy;
- CI: tests, lint, type checking, Bandit, dependency audit.

**Tests**

- correct CA/SAN succeeds;
- wrong hostname fails;
- strict client sends no plaintext after STARTTLS refusal;
- oversized frame fails.

**Interview evidence**

Explain certificate-chain validation versus proof of private-key possession, and explain the difference between a network MITM and a compromised trusted CA.

## Week 6 — portfolio release

**Deliverables**

- clean README and five-minute demo;
- architecture and threat model;
- legacy before/after audit;
- security claims/limitations;
- ADRs;
- test evidence;
- warm-theme HTML blueprint;
- one concise resume entry and targeted interview stories.

**Demo order**

1. show the old `recv(1024)`/hostname/fallback problems in the audit;
2. run `pytest`;
3. run `scripts/demo_in_process.py`;
4. show ciphertext in the database and local plaintext at Bob;
5. show replay/tamper/BOLA tests;
6. show TLS hostname failure and strict downgrade test;
7. finish with limitations and the production integration path.

## Optional phase 2 — only after version one is polished

Choose at most one:

- **Product Security track:** add password/passkey accounts, device revocation, and an ASVS control mapping;
- **Cisco/network-security track:** add a small packet-capture walkthrough and automated TLS configuration test;
- **Security-automation track:** build a Python tool that normalizes Bandit/Semgrep/pip-audit findings and opens deduplicated issues;
- **Production-messaging track:** create a TypeScript/Java/Swift client adapter around a reviewed protocol library.

Do not add all four at once.
