# Threat model

## Security goals

1. A network observer cannot read API credentials or application content in a deployed HTTPS configuration.
2. The relay and database do not receive message plaintext or client private keys, and keep ciphertext only until delivery (v2).
3. An unrelated registered device cannot read or acknowledge another device's envelope.
4. Ciphertext or authenticated-metadata modification is detected.
5. Replayed messages are never shown twice, and duplicate submissions are idempotent at the relay.
6. A malicious message-number jump cannot force unbounded key derivation.
7. A peer-key change is visible instead of silently trusted.
8. One malicious device cannot block another device's inbox (v2).
9. A stolen state file does not reveal keys without the passphrase (v2).
10. A lost or compromised device can be cut off (v2).
11. A STARTTLS refusal in the optional lab causes a strict client to abort.

## Assets

| Asset | Consequence of compromise |
|---|---|
| plaintext | loss of confidentiality |
| identity private keys | impersonation and possible session exposure |
| chain/message keys | decryption of a bounded set of messages, depending on the key stolen |
| bearer token | unauthorized use of one device's relay permissions until revoked |
| public-key directory integrity | peer-key substitution and possible active MITM |
| routing metadata | relationship, timing, size and activity disclosure |
| service availability | delayed or lost communication |
| source/build pipeline | malicious code can steal keys before encryption |

## Adversaries

- passive network observer;
- active network attacker;
- malicious registered device;
- compromised relay or database operator;
- malicious public-key directory;
- attacker with a stolen device state file;
- dependency or CI supply-chain attacker;
- denial-of-service actor.

## What happens if each part is compromised

This table summarises the state after Phase 0. "Planned" rows link to the [v2 roadmap](V2_ROADMAP.md).

| If an attacker gets… | v1 | v2 now | Proven by | Still open (planned) |
|---|---|---|---|---|
| The network path (dev, plain HTTP) | Tokens and metadata visible | Same in dev; TLS is a deployment concern | — | Deployment phase: TLS 1.3 with hybrid post-quantum key exchange in front of the relay |
| A log line containing a WebSocket URL | Usable single-use ticket | Tickets never appear in URLs | `test_websocket.py` | — |
| The relay database | Every ciphertext ever sent, forever | Only undelivered ciphertext (≤ 30 days) plus content-free tombstones | `test_retention.py` | Responder forward secrecy via one-time prekeys (post-quantum phase) |
| The database **and**, later, a responder's state file | All past sessions decryptable | Only still-queued messages and backups | `test_retention.py`, `test_state_encryption.py` | Same as above |
| A device's state file | Private keys, token and chain keys in plaintext JSON | Ciphertext; offline guessing at Argon2id cost | `test_state_encryption.py` | DH ratchet for post-compromise recovery (post-quantum phase) |
| A device itself (lost or stolen) | No way to cut it off | Self or operator revocation; token dead; ID reserved; peers refuse it | `test_revocation.py` | Account-based revocation and new-device alerts (identity phase) |
| A registered account used for abuse | One junk envelope blocks a victim's inbox forever | Junk is quarantined and acked; the real messages arrive | `test_poison_messages.py` | Per-account quotas and anonymous rate-limited sending (later phases) |
| The relay itself (malicious) | Could replay delivered messages; server IDs trusted | Replays never shown twice; key substitution is held for verification | `test_poison_messages.py` | Key-transparency log with an auditor (post-quantum phase) |
| Another device's token | Can send as that device | Same until that device is revoked | `test_revocation.py` | Device-bound tokens (identity phase) |

## STRIDE review

| Category | Example | Implemented control | Remaining risk |
|---|---|---|---|
| Spoofing | Submit as Alice using Charlie's token; claim an unused device ID | Sender must equal the authenticated device; bundle self-signature; revoked IDs reserved | A stolen token works until revoked; no account-backed enrollment, so unused IDs can be squatted |
| Tampering | Flip ciphertext or recipient ID; edit the local state file | AES-GCM with AAD; server validation; authenticated state-file header | Endpoint malware can alter plaintext before encryption |
| Repudiation | Deny registration, ack or revocation | Audit events with actor, outcome and resource, including rejection reasons and revocations | The audit log is mutable and not a legal non-repudiation system |
| Information disclosure | Read the database, a state file or logs | No plaintext or private keys on the server; content purged on ack; encrypted state; no tickets in URLs | Metadata remains visible; backups may retain purged rows |
| Denial of service | Huge frame or ciphertext, counter gap, poison envelopes, silent sockets | Frame and ciphertext caps; rate limit; `MAX_SKIP`; quarantine; WebSocket auth timeout | The in-memory limiter is per process; no per-account quotas yet |
| Elevation of privilege | BOLA on inbox or ack | Every operation binds to the authenticated device | No account or admin roles exist |

## Key-directory substitution

A bundle self-signature proves that the agreement key is bound to the signing key inside that bundle. It does **not** prove that the directory gave every user the correct bundle. The client therefore pins the first bundle and refuses silent changes. v2 holds incoming messages from a peer whose bundle changed, instead of aborting sync, and tells the user how to verify the safety number.

A production system should add an account/device model, authenticated device-change events, and key transparency. Trust-on-first-use is a documented limitation, not a complete solution.

## Compromise analysis

### One message key leaks

Only the message protected by that key is exposed; the message key does not reveal the chain key.

### Current chain key leaks

Past consumed message keys cannot be derived from the current chain key, but future keys in that direction can. This educational protocol has no DH ratchet to recover future secrecy.

### Responder static agreement key leaks

An attacker holding recorded session-init material and the responder's static X25519 private key may reconstruct session roots. v2 shrinks what the relay holds (ciphertext is purged on delivery), but backups and still-queued messages remain exposed. That is why the project does not claim forward secrecy.

### State file is stolen

The attacker needs the passphrase. Offline guessing costs one Argon2id evaluation (64 MiB, t=3) per guess, so a weak passphrase is still crackable. Revoke the device as soon as the theft is noticed.

### Endpoint is actively compromised

Malware can read plaintext, private keys, screen contents and future messages, and can capture the passphrase. Cryptography cannot protect an endpoint while the attacker controls it.

## Abuse and privacy boundaries

The relay can observe device IDs, sender and recipient routing, timestamps, approximate ciphertext size, IP addresses at the transport layer, delivery status and coarse rejection reasons. It can drop or delay envelopes; the client detects duplicates and replays. E2EE does not create anonymity or availability.
