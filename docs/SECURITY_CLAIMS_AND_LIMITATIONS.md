# Security claims and limitations

Every claim below is backed by code and an automated test or check. Items marked **v2** were added in Phase 0; each closes a gap the v1 documentation listed and has a test that failed on v1. The [deployment claims](#deployment-claims-phase-1) were added in Phase 1.

## Claims supported by code and tests

**Identity and session establishment**
- Public bundles and session-init key shares are authenticated with Ed25519 signatures.
- X25519 establishes shared secret material without transmitting private values.
- HKDF separates the root key from the two directional chain keys.

**Message protection**
- Every message uses a new HMAC-derived AES-256-GCM key.
- Version, sender, recipient, session, client message ID and message number are authenticated as AAD.
- A failed authentication tag does not advance live receive state.
- **v2:** A new session is stored only after its first message authenticates.
- Replayed or already-consumed messages are rejected.
- **v2:** A replay is never shown twice, even when a malicious relay re-queues a delivered envelope. De-duplication uses `(sender, client_message_id)`, which is bound into the AAD, and the receive ratchet is the backstop.
- Messages that arrive out of order still open, within a gap of 50. A session keeps at most 50 keys for missing messages and forgets the oldest first.

**Inbox robustness (v2)**
- One bad envelope cannot block an inbox. Messages that fail parsing, session setup, authentication, replay, skip or revocation checks are quarantined, recorded without content, and acknowledged as rejected.
- `sync` reads up to 50 inbox pages per run and reports when more are waiting. When the relay limits the rate, it waits as long as the relay asks and goes on.
- Messages from a peer whose key changed are held, not discarded, until the user verifies the new safety number. Only `fingerprint --accept-key-change` accepts new keys, and it shows that number. First contact with a device shows its number too.
- One peer can open at most 50 sessions with a device. Further ones are refused, so nobody can grow another person's state file without limit.
- When a message arrives, `sync` reports earlier ones that did not. A relay that drops the newest messages is noticed only once a later one gets through.
- Text from other people and from the relay cannot act on the terminal: control and invisible characters are shown as escapes. A message cannot pass for one from somebody else, because only the sender's name stands at the left margin.
- The client talks only to the address it registered at. It follows no redirects, so a relay cannot send its users elsewhere.

**Relay storage**
- The relay stores ciphertext, never plaintext or client private keys.
- **v2:** Ciphertext and session-init are purged when the recipient acknowledges a message (delivered or rejected).
- **v2:** Undelivered ciphertext expires after a configurable TTL. The relay runs the purge itself every hour, and `secure-chat-admin purge` runs it on demand. It works in batches, so a large queue cannot exhaust the relay's memory or run into the database's time limit.
- **v2:** Retries stay idempotent after the purge, using a SHA-256 envelope digest.
- **v2:** The schema is managed by migrations that are tested against the models on SQLite and PostgreSQL. A v1 database is refused with guidance.

**Local state (v2)**
- The client state file (identity keys, token, chain keys, skipped keys) is encrypted with AES-256-GCM under an Argon2id-derived key (t=3, 64 MiB, p=4).
- The header is authenticated, so edits and KDF downgrades fail.
- KDF parameters are bounded before derivation.
- Plaintext files are refused.
- A command locks the file until it is done, so two commands at once do not undo each other's changes.

**Relay authorization**
- Bearer authorization binds message send, inbox and ack to a device. Acknowledging another device's message gets the same 404 as a message that does not exist, so callers cannot probe which IDs are in use.
- Every envelope field is checked for format and length before anything else uses it: canonical UUIDs, bounded lower-case device IDs, version 1, and keys, nonces and signatures of their exact sizes. Bad input is a 422, never a server error.
- Duplicate client UUIDs are idempotent, and conflicting counters are rejected.
- Rejection reasons on ack are a fixed, content-free list and are audited.

**Limits (v2)**
- One sender can have at most 200 undelivered messages, and a relay at most 50 active devices, so the queue stays under 2 GB. Beyond that the relay answers 507; the client keeps the message and sends it later.
- A signed-in device is counted by its name, so it gets no fresh allowance from another address. Everyone else is counted by address: registrations, WebSocket connections and failed sign-ins. An address that failed too often is refused before the relay asks the database.

**WebSocket (v2)**
- WebSocket tickets are single-use, expire after 60 s, and are only accepted in the first frame, never in the URL.
- A ticket that arrives in a URL anyway is used up by the refusal, and the relay does not log it.
- A socket that does not authenticate within the timeout is closed. After that its frames count against the device's rate limit.
- The Origin allowlist still applies.

**Device revocation (v2)**
- A device can revoke itself, and an operator can revoke a lost device.
- Its token stops working at once, even if the clean-up that follows fails. Then its queue is purged, both what others sent to it and what it sent. A WebSocket ticket issued before the revocation can no longer open a socket.
- Its ID can never be registered again.
- Peers see `410 Gone` and refuse to send to it. A message from it that still reaches them is quarantined, not shown.

**TLS lab:** requires a trusted private CA, a client certificate, a hostname match and TLS 1.3.

## Deployment claims (Phase 1)

Checked by `scripts/smoke_test.py` and `deploy/rehearse.sh` (locally, and in CI on every push to main and every pull request), and by `tests/test_config.py`, `tests/test_hardening.py`, `tests/test_migrations.py` and `tests/test_client_transport.py`.

**Transport**
- The edge accepts TLS 1.3 only, and TLS 1.2 handshakes fail. It prefers the hybrid post-quantum group X25519MLKEM768, which OpenSSL 3.5+ clients negotiate by default, and still serves classical clients with X25519.
- HSTS (one year) and no-store, nosniff, frame-deny and CSP headers are sent. No `Server` header over HTTPS; the redirect from port 80 names Caddy.
- The client refuses to send credentials over plain HTTP, except to localhost.

**Access**
- A production relay will not start unless registration is invite-only, origins are HTTPS, the database is PostgreSQL and trusted proxies are explicit.
- The invite token is checked in constant time before the request body is read, rate-limited per IP, and every wrong or missing invite is audited (requests over the rate limit are refused before that check).
- Only registered devices can read the key directory.

**Isolation and least privilege**
- The relay has no route to the internet, a read-only root filesystem, no Linux capabilities, a non-root user, and no access to the instance's AWS role.
- The relay's database role can read and write rows but cannot create, alter, drop or truncate tables. Migrations run separately as the schema owner.
- The audit log is append-only: a trigger refuses UPDATE and DELETE on `audit_events` for every role, so a compromised relay cannot rewrite or erase its own trail.
- Secrets are generated on the instance and stored only in SSM (KMS-encrypted) and in files mounted into the containers that need them.

**Operations**
- No secret or bearer token appears in any container log. A gate searches every log for them.
- Backups are verified before upload and are write-once for the host (no overwrite, no delete). A restore runs as the schema owner, never the superuser. A restore drill deletes every row, restores the backup and checks that every table's row count and contents match. A device that was revoked after the backup stays revoked after the restore, unless the old database is gone. A deploy that cannot take its backup stops before it changes anything.
- A rotated invite token takes effect on the next deploy, and the old one stops working. The rehearsal checks this on every run: it rotates the token, redeploys the relay, and requires a 403 for the old token and a pass for the new one.
- Images are built only from hash-pinned wheels and deployed by digest. The image starts in production mode, so without its settings it refuses to run. Release images are scanned on both platforms before they are signed; the server does not verify signatures yet, and the first deploy uses an image built on your laptop.

## Claims intentionally not made

**Protocol**
- Not Signal, X3DH, PQXDH, Double Ratchet, MLS, or any interoperable protocol.
- Not independently audited.
- **No full forward secrecy or post-compromise security.** The responder's static X25519 key takes part in every session, and there is no DH ratchet. Purging delivered ciphertext shortens the exposure window but is **not** forward secrecy: queued ciphertext and database backups can still be decrypted later with the responder's key.

**Accounts and directory**
- No authenticated user-account enrollment. A production relay requires the shared invite token, but among invitees the first registrant can claim an unused device ID. Revoked IDs are reserved.
- No multi-device accounts, account recovery, or key transparency. Directory trust is trust-on-first-use plus safety numbers.
- Device tokens do not expire: each lasts until its device is revoked, and there is no rotation yet ([ADR-015](adr/015-device-tokens-last-until-revoked.md)).

**Endpoints and storage**
- No protection from compromised endpoints.
- A passphrase-encrypted file is not an OS keystore. It is only as strong as the passphrase against offline guessing, and Python cannot reliably wipe keys from memory.
- No guarantee that purged data is gone from database backups, filesystem snapshots or storage media.
- A client installed with pipx takes its dependencies from PyPI, at the newest versions the package allows. Only the relay image is built from the hash-pinned list.

**Network and operations**
- No metadata anonymity: the relay sees device IDs, routing, timing, sizes, delivery status and rejection categories.
- No distributed abuse prevention (the rate limiter is per process) or high-availability deployment: the relay is one host in one region, with daily backups.
- The storage limits stop one person from filling the relay, not every nuisance. Two devices that work together, one sending and one acknowledging, can still write about 160 MB of metadata and audit rows a day. One holder of the invite token can register all 50 devices, until the operator revokes them. Somebody who shares your address, for example in an office, can get it refused for a minute at a time with 120 failed sign-ins. Requests that arrive at the same moment can pass a limit by a few.
- No central log retention or alerting yet (Phase 3).
- The deployment trusts AWS, the DuckDNS login (whoever controls it can get certificates for the name), Let's Encrypt, the base images' maintainers, and Alpine's package repository (the image build applies its security fixes).

## Why AES-GCM is appropriate here

AES-GCM is an AEAD construction: it provides confidentiality and an authentication tag. Each message key is derived independently and used once, so a random 96-bit nonce per message is safe and keeps the envelope explicit. The state file reuses one derived key across saves, so its random 96-bit nonces stay far below the collision bound for any realistic number of saves.

## Why the raw X25519 result is not used directly

The raw key-agreement output is input key material. HKDF turns it into a root key tied to the session UUID, then derives independent Alice→Bob and Bob→Alice chains. Key separation stops the same bytes being reused for unrelated cryptographic roles.

## Why the relay verifies the session-init signature

The client must verify it, because the client is the security endpoint. The relay also checks basic consistency and the signature, so it rejects malformed or spoofed session-init messages early. This is defence in depth; it does not give the relay plaintext access.

## Production path

A production version should keep the service and product-security work but replace `crypto/session.py` with a reviewed secure-messaging client protocol. It must also add:
- authenticated account and device enrollment, so public device IDs cannot be squatted;
- account-level device authorization and revocation;
- OS-backed client key storage;
- asynchronous prekeys and full ratcheting (planned post-quantum phase);
- recovery and device-change UX;
- key transparency or a comparable directory-integrity mechanism;
- independent protocol and security review;
- a privacy review, distributed abuse controls, high availability and central detection. TLS, secrets management, log hygiene, backups and an incident-response runbook are in place since Phase 1 ([DEPLOYMENT.md](DEPLOYMENT.md)).
