# Threat model

## Security goals

1. A network observer cannot read API credentials or application content in a deployed HTTPS configuration.
2. The relay and database do not receive message plaintext or client private keys, and keep ciphertext only until delivery (v2).
3. An unrelated registered device cannot read or acknowledge another device's envelope.
4. Ciphertext or authenticated-metadata modification is detected.
5. Replayed messages are never shown twice, and duplicate submissions are idempotent at the relay.
6. A malicious message-number jump cannot force unbounded key derivation, and no sender can make a client store keys or sessions without limit.
7. A peer-key change is visible, with the safety number to compare, instead of silently trusted.
8. One malicious device cannot block another device's inbox (v2).
9. A stolen state file does not reveal keys without the passphrase (v2).
10. A lost or compromised device can be cut off (v2).
11. A STARTTLS refusal in the optional lab causes a strict client to abort.
12. A message cannot control the reader's terminal or pass for one from somebody else.

## Assets

| Asset | Consequence of compromise |
|---|---|
| plaintext | loss of confidentiality |
| identity private keys | impersonation and possible session exposure |
| chain/message keys | decryption of a bounded set of messages, depending on the key stolen |
| bearer token | unauthorized use of one device's relay permissions until revoked; tokens do not expire ([ADR-015](adr/015-device-tokens-last-until-revoked.md)) |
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

This table summarises the application after Phase 0, plus the transport row from Phase 1. The deployment's own components are in [Deployment (Phase 1)](#deployment-phase-1). "Planned" entries link to the [v2 roadmap](V2_ROADMAP.md).

| If an attacker gets… | v1 | v2 now | Proven by | Still open (planned) |
|---|---|---|---|---|
| The network path | Tokens and metadata visible over plain HTTP | Deployed behind TLS 1.3 only, hybrid X25519MLKEM768 preferred, HSTS; the client refuses plain HTTP except to localhost | `scripts/smoke_test.py`, `test_client_transport.py` | The E2EE layer itself is not post-quantum yet (post-quantum phase) |
| A log line containing a WebSocket URL | Usable single-use ticket | Tickets never belong in URLs; the relay refuses one it finds there, uses it up and does not log it | `test_websocket.py` | — |
| The relay database | Every ciphertext ever sent, forever | Undelivered ciphertext (≤ 30 days), message records without content (90 days), every device's name, public keys and token hash, and the audit log, which nothing trims and which shows when each device sent and acknowledged messages | `test_retention.py` | Responder forward secrecy via one-time prekeys (post-quantum phase) |
| The database **and**, later, a responder's state file | All past sessions decryptable | Only still-queued messages and backups | `test_retention.py`, `test_state_encryption.py` | Same as above |
| A device's state file | Private keys, token and chain keys in plaintext JSON | Ciphertext; offline guessing at Argon2id cost | `test_state_encryption.py` | DH ratchet for post-compromise recovery (post-quantum phase) |
| A device itself (lost or stolen) | No way to cut it off | Self or operator revocation; token dead; ID reserved; peers refuse it | `test_revocation.py` | Account-based revocation and new-device alerts (identity phase) |
| A registered account used for abuse | One junk envelope blocks a victim's inbox forever | Junk is quarantined and acked; the real messages arrive. At most 200 undelivered messages per sender; revoking the sender drops them | `test_poison_messages.py`, `test_limits.py` | Accounts, and anonymous rate-limited sending (later phases) |
| The relay itself (malicious) | Could replay delivered messages; server IDs trusted | Replays never shown twice; key substitution is held for verification | `test_poison_messages.py` | Key-transparency log with an auditor (post-quantum phase) |
| Another device's token | Can send as that device | Same until that device is revoked | `test_revocation.py` | Device-bound tokens (identity phase) |

## STRIDE review

| Category | Example | Implemented control | Remaining risk |
|---|---|---|---|
| Spoofing | Submit as Alice using Charlie's token; claim an unused device ID or a look-alike of a used one; forge a line from Alice inside a message | Sender must equal the authenticated device; bundle self-signature; revoked IDs reserved; lower-case IDs only; production registration needs the invite token; message text is escaped and indented | A stolen token works until revoked; anyone holding the shared invite can still squat unused IDs |
| Tampering | Flip ciphertext or recipient ID; edit the local state file | AES-GCM with AAD; server validation; authenticated state-file header | Endpoint malware can alter plaintext before encryption |
| Repudiation | Deny registration, ack or revocation | Audit events with actor, outcome and resource, including rejection reasons and revocations; the relay cannot rewrite or delete them (a trigger refuses UPDATE and DELETE) | The schema owner and root on the host can still clear the log; it is not a legal non-repudiation system |
| Information disclosure | Read the database, a state file or logs | No plaintext or private keys on the server; content purged on ack; encrypted state; no tickets in URLs | Metadata remains visible; backups may retain purged rows |
| Denial of service | Huge frame or ciphertext, counter gap, poison envelopes, silent sockets, socket floods, slow readers, a full disk, token guessing | Frame, body and ciphertext caps (also at the edge); 200 undelivered messages per sender and 50 active devices; rate limits per signed-in device, and per address for everyone else, with a tighter registration limit; purges in small batches; `MAX_SKIP`; quarantine; WebSocket auth timeout; five sockets per device; notification timeout | The in-memory limiter is per process; two devices that work together can write about 160 MB of metadata a day; one holder of the invite can take all 50 places until the operator revokes them; one host, no DDoS protection beyond AWS Shield Standard |
| Elevation of privilege | BOLA on inbox or ack | Every operation binds to the authenticated device | No account or admin roles exist |

## Key-directory substitution

A bundle self-signature proves that the agreement key is bound to the signing key inside that bundle. It does **not** prove that the directory gave every user the correct bundle. The client therefore pins the first bundle and refuses silent changes. v2 holds incoming messages from a peer whose bundle changed, instead of aborting sync. It shows the new safety number, says what a change can mean, and accepts the new bundle only through a command of its own.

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

The relay can observe device IDs, sender and recipient routing, timestamps, approximate ciphertext size, IP addresses at the transport layer, delivery status and coarse rejection reasons. It can drop or delay envelopes; the client detects duplicates and replays, and reports a gap as soon as a later message arrives. E2EE does not create anonymity or availability.

## Deployment (Phase 1)

The deployment ([DEPLOYMENT.md](DEPLOYMENT.md), ADRs [012](adr/012-single-host-aws-deployment.md) to [014](adr/014-migrations-and-least-privilege-database-roles.md)) adds new things to protect and new ways in.

### New assets

| Asset | Consequence of compromise |
|---|---|
| TLS private key (Caddy's data volume) | Impersonation of the relay to clients until the certificate expires (90 days) |
| Invite token | Strangers can register devices; it does not grant access to existing devices |
| Database passwords | Owner: schema changes. App: read and write rows, as the relay can |
| Database backups in S3 | The same metadata and queued ciphertext as the live database, for 30 days |
| AWS credentials of the operator | Full control of the deployment |
| DuckDNS login | Control of the hostname, hence of certificates issued for it |
| Image registry and CI | Ability to ship a malicious relay |
| API key of the AI reviewer | Model requests at the project's expense, up to its monthly limit; no way into the repository or the relay |

### What happens if each part is compromised

| If an attacker gets… | Impact | Controls | Verified by |
|---|---|---|---|
| Code execution in the relay container | Rows in the database: metadata, queued ciphertext, token hashes. No plaintext and no private keys exist there | Read-only root, no capabilities, non-root user, no route to the internet, no AWS credentials (IMDS hop limit 1), a database role that cannot change the schema | `rehearse.sh` isolation gate; smoke test |
| SQL injection | As above, limited to rows | Parameterised SQLAlchemy queries; role without DDL; 5-second statement timeout | `rehearse.sh` privilege gate; CodeQL |
| Root on the host | Everything the host holds: secrets, database, TLS key, logs. It can also tamper with the relay to log metadata, and add a poisoned backup | No SSH; Session Manager is authenticated and audited by AWS; daily security updates; write-once backups (no overwrite, no delete); restores run as the schema owner, never the superuser, and incident restores name a backup from before the compromise | Terraform review; Trivy IaC scan |
| The instance role (off the host) | Read the stack's config and its SSM parameters; overwrite the stack's secrets in SSM; read every backup; add backups; send alert emails | Least-privilege policy, with an explicit deny for every other SSM parameter; backups only with `If-None-Match`, no delete; KMS use only through S3 and SSM; reachable only from the host | `iam.tf` |
| The backup bucket | Metadata and queued ciphertext from the last 30 days | Private bucket, TLS-only policy, KMS encryption, no public access, versioning | Trivy IaC scan |
| The operator's AWS account | Everything, including the ability to replace the relay | MFA, no root use, a dedicated account, a budget alert | Out of band |
| The DuckDNS login | Point the name elsewhere and get a valid certificate; clients then send bearer tokens there. E2EE still protects content, and safety numbers expose substituted keys | MFA on the login provider; certificate-transparency monitoring (recommended) | Out of band |
| The image pipeline | A malicious relay can log metadata and serve substituted keys, but cannot decrypt messages | SHA-pinned actions, hash-locked dependencies and tools, a scan of both platforms before signing in a job that can neither push nor sign, keyless signatures with provenance and SBOM, deploy by digest | `ci.yml`, `release.yml` |
| The text of a pull request (prompt injection) | The AI reviewer can be talked into bad advice: silence about a fault, or false remarks. It cannot approve, comment, push or read a secret | No tools and one read permission; the change is passed as data; the answer must fit a fixed shape and is escaped; never a required check ([ADR-016](adr/016-advisory-ai-review.md)) | `tests/test_ai_review.py`; three attacks in `evals/ai_review/` |
| The model provider | It sees every reviewed change (public anyway) and could give false advice, or stop answering | Nothing else is sent; a person decides; without an answer the check says `NOT REVIEWED` | `tests/test_ai_review.py` |
| A Caddy or relay log | Request metadata | Neither logs bodies, tokens or invite headers, in access or error logs; a gate fails the build if any secret appears in any log, after forcing a failed invited request | `rehearse.sh` leak gate |

### Residual risks accepted for now

- **One host, one region.** There is no high availability. A restore takes about 30 minutes, and up to a day of data since the last backup can be lost.
- **Many connections at once.** One client can use up Caddy's memory with 2,000 half-sent requests (471 MB, measured; 1,000 did no harm). Caddy restarts within about a second and nothing is lost, but open connections drop, and the attacker can repeat it. Slow requests are cut off after 30 seconds, but nothing limits connections per address.
- **Open egress destinations.** Outbound traffic is limited to ports 80 and 443, but not to specific hosts (recorded in `network.tf`).
- **Shared invite token.** There is no per-user enrollment until the identity phase.
- **The AI reviewer is not a control.** It misses faults, and nothing may rely on it. Anybody who can push a branch can read its key ([ADR-016](adr/016-advisory-ai-review.md)).
- **No central log retention yet, and nobody is told about an attack.** Emails cover a stopped server, a failed backup and the budget. Detection from logs is Phase 3.
