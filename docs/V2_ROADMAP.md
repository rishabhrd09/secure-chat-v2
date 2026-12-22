# Secure Chat v2 roadmap

**Goal:** a deployed end-to-end-encrypted messenger, with an AI assistant that cannot break its encryption, secured the way product-security teams secure real products.

**Current focus:** the foundation, phases 0 and 1: everything built, tested and rehearsed, then published and deployed once. Phases 2 to 7 are optional extensions for later, taken one at a time; each ships on its own, with tests that fail before the change and pass after. Together they are about 17 weeks at roughly 20 hours a week.

| Phase | Weeks | Scope | Status |
|---|---|---|---|
| **0. Fix and publish** | 1 | The five documented gaps: poison-message DoS, plaintext state file, WebSocket ticket in the URL, ciphertext kept forever, revocation not wired. Plus CI green and patched `cryptography` | **Done**, except publishing the repo |
| **1. Deploy for real** | 2–3 | AWS via Terraform; GitHub Actions deploys through OIDC (no stored keys); KMS for server secrets; least-privilege IAM; Postgres with migrations (Alembic); TLS 1.3 with hybrid post-quantum key exchange in front of the relay | **Built and rehearsed locally**; CI is set up to rehearse it on every push to main and every pull request once the repository is published. The first AWS deploy is next. Deploying from GitHub Actions through OIDC is not built yet: it needs the repository on GitHub |
| 2. Automation and signing | 4–5 | Custom Semgrep rules for this codebase's crypto invariants; CodeQL; secret, dependency and IaC scanning; ZAP against staging; SHA-pinned actions; signed images with an SBOM and provenance; a written vulnerability-triage log | **Partly done early:** CodeQL, SHA-pinned actions, Dependabot with a cooldown, dependency, image and IaC scanning, signed images with SBOM and provenance, and a release that runs every CI check first. Secret scanning of every commit is done too. Remaining: Semgrep rules, ZAP (needs a staging environment), the triage log, and verifying image signatures before a deploy |
| 3. Detection and response | 6–7 | Structured security events (rejection reasons, revocations, auth failures) into OpenSearch; Sigma rules, each tested by replaying the attack; runbooks; one tabletop exercise | Planned. Groundwork exists: audit events and JSON security logs, and an incident section in the runbook |
| 4. AI agent layer | 8–10 | A local MCP server so an assistant can read and draft messages with user-scoped permissions, a client allowlist, approval before sending, the Rule of Two, pinned tool definitions and a usage log; plus an alert-triage agent with read-only tools, approval-gated actions and an evaluation set | Planned |
| 5. Identity and API | 11–12 | Accounts through an OIDC provider; device-bound tokens (DPoP); passkey re-authentication to add a device; authorization tests generated from the OpenAPI spec; OPA policies | Planned |
| 6. Post-quantum E2EE | 13–15 | Prekeys with an X25519 + ML-KEM-768 handshake (PQXDH-style) for responder forward secrecy; a DH ratchet for post-compromise security; a Merkle key-transparency log with a public auditor | Planned, as a learning extension: a production messenger would adopt a reviewed library such as libsignal instead (ADR-003) |
| 7. Anonymous sending (optional) | 16–17 | RSA blind-signature tokens (RFC 9474, Privacy Pass style) with per-epoch quotas, plus sealed sender. See [ADR-011](adr/011-thesis-anonymous-credential-lessons.md) | Planned |

## Also planned, not yet in a phase

- Rotating a device's token without registering again ([ADR-015](adr/015-device-tokens-last-until-revoked.md)).
- Running more than one relay process: a shared rate limiter (for example Redis), closing sockets across processes, managed hosting such as Fargate and RDS ([ADR-010](adr/010-device-revocation.md), [ADR-012](adr/012-single-host-aws-deployment.md)).
- An OS keystore for the client's keys ([ADR-008](adr/008-encrypt-local-state-at-rest.md)).
- With accounts: recovery, several devices per person, new-device alerts, per-user invites and per-account quotas.
- A staging environment, which ZAP in Phase 2 needs.
- Expand/contract migrations, so a release can roll back without a restore ([ADR-014](adr/014-migrations-and-least-privilege-database-roles.md)).
- Certificate-transparency monitoring for the domain.
- For a real product: a reviewed protocol library such as libsignal, and independent security and privacy reviews ([ADR-003](adr/003-educational-protocol-not-production-signal.md)).

## Phase 0 evidence

| Gap (v1) | Fix | Test file (failed on v1) | ADR |
|---|---|---|---|
| One junk envelope blocked a recipient's inbox forever; only the first page was read | Per-message isolation; quarantine and rejected ack; held messages on key change; full paging; AEAD-bound de-duplication | `tests/test_poison_messages.py` | [007](adr/007-quarantine-poison-messages.md) |
| Private keys, token and chain keys stored as plaintext JSON | Argon2id + AES-256-GCM state file with an authenticated header and bounded KDF; `migrate-state` | `tests/test_state_encryption.py` | [008](adr/008-encrypt-local-state-at-rest.md) |
| WebSocket ticket in the URL query string | Ticket only in the first frame, with an auth timeout | `tests/test_websocket.py` | [009](adr/009-websocket-ticket-in-first-frame.md) |
| Ciphertext and session-init kept forever | Purge on ack; TTL purge job; digest-based idempotency; schema guard | `tests/test_retention.py` | [006](adr/006-purge-ciphertext-after-delivery.md) |
| `revoked` column never set | Self and operator revocation; 410 for peers; purge; reserved IDs; client handling | `tests/test_revocation.py` | [010](adr/010-device-revocation.md) |

## Phase 1 evidence

| Control | How it is built | How it is checked | ADR |
|---|---|---|---|
| TLS 1.3 only, hybrid post-quantum key exchange preferred, HSTS | Caddy with Let's Encrypt; `curves x25519mlkem768 x25519 secp256r1` | Smoke test (TLS 1.2 refused); `openssl s_client` shows X25519MLKEM768 | [012](adr/012-single-host-aws-deployment.md) |
| The relay refuses unsafe production settings | `Settings.production_problems()` at startup | `tests/test_config.py`; the image exits with code 2 in CI | [012](adr/012-single-host-aws-deployment.md) |
| Invite-only registration, members-only key directory | Pre-validation dependency, constant-time digest compare, its own rate limit, audit | `tests/test_hardening.py`, `tests/test_client_transport.py`, smoke test | [013](adr/013-invite-only-registration.md) |
| Migrations; least-privilege database roles | Alembic baseline; one-shot migrate as owner; relay role with rows only | `tests/test_migrations.py` (SQLite and Postgres); rehearsal privilege gate | [014](adr/014-migrations-and-least-privilege-database-roles.md) |
| Container isolation | Internal networks, read-only root, no capabilities, non-root, IMDS hop limit 1 | Rehearsal isolation gate; CI image job | [012](adr/012-single-host-aws-deployment.md) |
| Secrets never pass through state, user-data or CI | Generated on the instance into SSM (KMS); Compose file secrets; rotation recreates the relay | Rehearsal gate: after a rotation and redeploy, the old token gets 403 and the new one passes | [012](adr/012-single-host-aws-deployment.md) |
| No secrets in logs | Relay logs no headers or bodies; Caddy drops `X-Invite-Token` and URL parameters | Rehearsal leak gate (it found the Caddy leak) | [013](adr/013-invite-only-registration.md) |
| Backups that restore | Nightly verified `pg_dump` to S3, plus one before every deploy, which stops without it; an email when one fails | Rehearsal restore drill (every table's rows compared; a revoked token stays dead); `tests/test_deploy_scripts.py` | [014](adr/014-migrations-and-least-privilege-database-roles.md) |
| Least-privilege cloud | VPC with 80/443 only, no SSH, scoped instance role, one KMS key, flow logs | `terraform test`; Trivy IaC scan (three recorded acceptances) | [012](adr/012-single-host-aws-deployment.md) |
| Supply chain | Hash-locked wheels, digest-pinned base images with Alpine's security fixes applied at build, SHA-pinned actions, scan-then-sign | CI; the release workflow, which first runs at the first tag and runs every CI check itself; actionlint and zizmor in CI | — |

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
