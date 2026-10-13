# Security claims and limitations

Every claim below is backed by code and an automated test. Items marked **v2** were added in Phase 0. Each closes a gap the v1 documentation listed and has a test that failed on v1.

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
- Bounded skipped-key processing supports ordinary out-of-order delivery.

**Inbox robustness (v2)**
- One bad envelope cannot block an inbox. Messages that fail parsing, session setup, authentication, replay, skip or revocation checks are quarantined, recorded without content, and acknowledged as rejected.
- `sync` reads every inbox page.
- Messages from a peer whose key changed are held, not discarded, until the user verifies the new safety number.

**Relay storage**
- The relay stores ciphertext, never plaintext or client private keys.
- **v2:** Ciphertext and session-init are purged when the recipient acknowledges a message (delivered or rejected).
- **v2:** Undelivered ciphertext expires after a configurable TTL (`secure-chat-admin purge`).
- **v2:** Retries stay idempotent after the purge, using a SHA-256 envelope digest.
- **v2:** A v1 database is refused at startup instead of failing later.

**Local state (v2)**
- The client state file (identity keys, token, chain keys, skipped keys) is encrypted with AES-256-GCM under an Argon2id-derived key (t=3, 64 MiB, p=4).
- The header is authenticated, so edits and KDF downgrades fail.
- KDF parameters are bounded before derivation.
- v1 plaintext files are refused until `migrate-state` encrypts them.

**Relay authorization**
- Bearer authorization binds message send, inbox and ack to a device.
- Duplicate client UUIDs are idempotent, and conflicting counters are rejected.
- Rejection reasons on ack are a fixed, content-free list and are audited.

**WebSocket (v2)**
- WebSocket tickets are single-use, expire after 60 s, and are only accepted in the first frame, never in the URL.
- A socket that does not authenticate within the timeout is closed.
- The Origin allowlist still applies.

**Device revocation (v2)**
- A device can revoke itself, and an operator can revoke a lost device.
- Its token stops working and queued ciphertext for it is purged.
- Its ID can never be registered again.
- Peers see `410 Gone`, refuse to send to it, and quarantine messages it had queued.

**TLS lab:** requires a trusted private CA, a client certificate, a hostname match and TLS 1.3.

## Claims intentionally not made

**Protocol**
- Not Signal, X3DH, PQXDH, Double Ratchet, MLS, or any interoperable protocol.
- Not independently audited.
- **No full forward secrecy or post-compromise security.** The responder's static X25519 key takes part in every session, and there is no DH ratchet. Purging delivered ciphertext shortens the exposure window but is **not** forward secrecy: queued ciphertext and database backups can still be decrypted later with the responder's key.

**Accounts and directory**
- No authenticated user-account enrollment: the first registrant can claim an unused device ID. Revoked IDs, however, are reserved.
- No multi-device accounts, account recovery, or key transparency. Directory trust is trust-on-first-use plus safety numbers.

**Endpoints and storage**
- No protection from compromised endpoints.
- A passphrase-encrypted file is not an OS keystore. It is only as strong as the passphrase against offline guessing, and Python cannot reliably wipe keys from memory.
- No guarantee that purged data is gone from database backups, filesystem snapshots or storage media.

**Network and operations**
- No metadata anonymity: the relay sees device IDs, routing, timing, sizes, delivery status and rejection categories.
- No distributed abuse prevention (the rate limiter is per process) or high-availability deployment.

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
- production TLS, secrets management, logging controls, abuse controls, backups, incident response and a privacy review.
