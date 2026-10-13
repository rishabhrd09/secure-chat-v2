# Changelog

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
