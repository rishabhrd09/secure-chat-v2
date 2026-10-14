# Changelog

## 2.0.0a1, Phase 1 (unreleased)

### Fixed
- **The relay could not serve from a container:** `secure-chat-api` was hard-wired to 127.0.0.1:8000. Host and port are now settings, and uvicorn trusts `X-Forwarded-For` only from configured proxies, so rate limits key on the real client IP.
- **Caddy logged the invite token** (custom headers are not redacted by default). Found by the rehearsal's leak gate; the access log now drops the header.
- Rate-limit windows were never forgotten; a client could hold unlimited WebSockets; a recipient that stopped reading could stall senders.

### Added
- **Production mode** (`SECURE_CHAT_ENV=production`) refuses to start with SQLite, non-HTTPS or loopback origins, no invite token, or `*` as a trusted proxy.
- **Invite-only registration** (`SECURE_CHAT_INVITE_TOKEN`, `X-Invite-Token`), checked before body validation, with its own rate limit and an audit event for every refusal. (ADR-013)
- **Alembic migrations** with a v2 baseline; `secure-chat-admin migrate`; v2.0.0a0 databases are adopted. Production migrates as a separate step under an owner role, and the relay uses a role without DDL. (ADR-014)
- `/readyz`, JSON logs with request IDs, audit events mirrored to the log, no-store and nosniff headers, a request-body limit, and an hourly in-process retention purge.
- Secrets can be read from files (`*_FILE`); `repr(Settings)` hides them.
- The deployment: a hardened Alpine image built from hash-pinned wheels; a Compose stack (Caddy with TLS 1.3 and hybrid post-quantum key exchange, the relay, PostgreSQL 17) with internal networks and read-only containers; host scripts for deploy, secrets, backup, restore and operator commands; systemd units; Terraform for AWS. (ADR-012)
- `scripts/smoke_test.py` (24 checks against a live relay) and `deploy/rehearse.sh` (the production stack locally, with isolation, restore and leak gates).
- CI: the tests on PostgreSQL, coverage, image and IaC scans, the rehearsal, Terraform and ShellCheck. A release workflow that scans, then signs, with SBOM and provenance. CodeQL. Dependabot with a cooldown. Every action is SHA-pinned.
- `docs/DEPLOYMENT.md`, `docs/HANDS_ON_LAB.md`, ADRs 012–014, deployment sections in the threat model and claims.

### Changed
- **Bundle lookups need a device token** (only members can read the key directory).
- The client refuses to send credentials over plain HTTP except to localhost, and asks for the invite token when the relay requires one.
- Constraint names follow a naming convention, so migrations can refer to them on every database.
- uvicorn is installed without the reload watcher and the `.env` and YAML loaders.

## 2.0.0a0, Phase 0 (unreleased)

### Security fixes
- **Poison messages no longer block an inbox.** Each message is processed in isolation. Failures are quarantined without content and acked as `rejected` with a coarse reason. Every inbox page is read, and messages from a peer whose key changed are held until verified. (ADR-007)
- **The client state file is encrypted at rest** with AES-256-GCM under an Argon2id key (t=3, 64 MiB, p=4). The header is authenticated and the KDF parameters are bounded. `migrate-state` encrypts v1 files. (ADR-008)
- **WebSocket tickets are no longer accepted in URLs.** They must be sent in the first frame within a timeout. (ADR-009)
- **The relay purges ciphertext on delivery.** A TTL purge job handles undelivered messages, and idempotency now uses an envelope digest. (ADR-006)
- **Device revocation works.** It is available self-service and to operators, returns 410 for peers, purges queued ciphertext, reserves the device ID, and the client refuses revoked peers. (ADR-010)
- **De-duplication no longer trusts relay-assigned IDs.** It uses `(sender, client_message_id)`, which is bound into the AEAD associated data. A new session is stored only after its first message verifies.
- `cryptography` upgraded to ≥ 50.0.2, fixing PYSEC-2026-3552/3553/3554 and GHSA-537c-gmf6-5ccf.

### Added
- `secure-chat-admin` with `purge` and `revoke-device`.
- Client commands `quarantine`, `revoke --yes` and `migrate-state`.
- Settings `SECURE_CHAT_WS_AUTH_TIMEOUT`, `SECURE_CHAT_UNDELIVERED_TTL_DAYS` and `SECURE_CHAT_TOMBSTONE_TTL_DAYS`.
- An in-process harness that runs the real CLI code against the real relay (`tests/conftest.py`).
- ADR-011, lessons from the M.Tech anonymous-credential scheme.

### Changed
- Bundle lookups and sends for revoked devices return 410 instead of 404.
- Ack accepts an optional `{"disposition", "reason"}` body.
- The demo decrypts the envelope returned by the relay.

### Breaking
- The relay database schema changed. The v2 relay refuses a v1 database until it is recreated.
- Client state files must be encrypted (`migrate-state`), and the CLI needs a passphrase.

## 0.1.0 (August 2026)
- Secure Chat Foundation: FastAPI ciphertext relay, educational E2EE client, TLS 1.3/mTLS lab, threat model and ADRs 001–005.
