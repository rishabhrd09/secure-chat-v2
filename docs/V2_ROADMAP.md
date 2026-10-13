# Secure Chat v2 roadmap

**Goal:** a deployed end-to-end-encrypted messenger, with an AI assistant that cannot break its encryption, secured the way product-security teams secure real products.

**Pace:** about 17 weeks at roughly 20 hours a week. Each phase ships on its own, with tests that fail before the change and pass after. Applying for jobs starts after Phase 2.

| Phase | Weeks | Scope | Status |
|---|---|---|---|
| **0. Fix and publish** | 1 | The five documented gaps: poison-message DoS, plaintext state file, WebSocket ticket in the URL, ciphertext kept forever, revocation not wired. Plus CI green and patched `cryptography` | **Done**, except publishing the repo |
| 1. Deploy for real | 2–3 | AWS via Terraform; GitHub Actions deploys through OIDC (no stored keys); KMS for server secrets; least-privilege IAM; Postgres with migrations (Alembic); TLS 1.3 with hybrid post-quantum key exchange in front of the relay | Next |
| 2. Automation and signing | 4–5 | Custom Semgrep rules for this codebase's crypto invariants; CodeQL; secret, dependency and IaC scanning; ZAP against staging; SHA-pinned actions; signed images with an SBOM and provenance; a written vulnerability-triage log | Planned |
| 3. Detection and response | 6–7 | Structured security events (rejection reasons, revocations, auth failures) into OpenSearch; Sigma rules, each tested by replaying the attack; runbooks; one tabletop exercise | Planned |
| 4. AI agent layer | 8–10 | A local MCP server so an assistant can read and draft messages with user-scoped permissions, a client allowlist, approval before sending, the Rule of Two, pinned tool definitions and a usage log; plus an alert-triage agent with read-only tools, approval-gated actions and an evaluation set | Planned |
| 5. Identity and API | 11–12 | Accounts through an OIDC provider; device-bound tokens (DPoP); passkey re-authentication to add a device; authorization tests generated from the OpenAPI spec; OPA policies | Planned |
| 6. Post-quantum E2EE | 13–15 | Prekeys with an X25519 + ML-KEM-768 handshake (PQXDH-style) for responder forward secrecy; a DH ratchet for post-compromise security; a Merkle key-transparency log with a public auditor | Planned |
| 7. Anonymous sending (optional) | 16–17 | RSA blind-signature tokens (RFC 9474, Privacy Pass style) with per-epoch quotas, plus sealed sender. See [ADR-011](adr/011-thesis-anonymous-credential-lessons.md) | Planned |

## Phase 0 evidence

| Gap (v1) | Fix | Test file (failed on v1) | ADR |
|---|---|---|---|
| One junk envelope blocked a recipient's inbox forever; only the first page was read | Per-message isolation; quarantine and rejected ack; held messages on key change; full paging; AEAD-bound de-duplication | `tests/test_poison_messages.py` | [007](adr/007-quarantine-poison-messages.md) |
| Private keys, token and chain keys stored as plaintext JSON | Argon2id + AES-256-GCM state file with an authenticated header and bounded KDF; `migrate-state` | `tests/test_state_encryption.py` | [008](adr/008-encrypt-local-state-at-rest.md) |
| WebSocket ticket in the URL query string | Ticket only in the first frame, with an auth timeout | `tests/test_websocket.py` | [009](adr/009-websocket-ticket-in-first-frame.md) |
| Ciphertext and session-init kept forever | Purge on ack; TTL purge job; digest-based idempotency; schema guard | `tests/test_retention.py` | [006](adr/006-purge-ciphertext-after-delivery.md) |
| `revoked` column never set | Self and operator revocation; 410 for peers; purge; reserved IDs; client handling | `tests/test_revocation.py` | [010](adr/010-device-revocation.md) |

## Skills each phase shows

| Phase | Skills postings ask for |
|---|---|
| 0 | Secure code review, threat modelling, vulnerability fixing with regression tests |
| 1 | Cloud security (IAM, KMS, network), TLS and PKI, infrastructure as code |
| 2 | Security automation, SAST/DAST/SCA, supply-chain integrity, vulnerability management |
| 3 | Detection engineering, incident response |
| 4 | AI/LLM and agent security, MCP authorization, evaluation |
| 5 | Authentication and authorization design, OAuth/OIDC, web/API security |
| 6 | Applied and post-quantum cryptography |
| 7 | Privacy engineering, anonymous credentials |
