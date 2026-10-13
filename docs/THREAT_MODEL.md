# Threat model

## Security goals

1. A network observer cannot read API credentials or application content in a deployed HTTPS configuration.
2. The relay and database do not receive message plaintext or client private keys.
3. An unrelated registered device cannot read or acknowledge another device's envelope.
4. Ciphertext or authenticated-metadata modification is detected.
5. Replayed messages are rejected by the recipient and duplicate submissions are idempotent at the relay.
6. A malicious message-number jump cannot force unbounded key derivation.
7. A peer-key change is visible instead of silently trusted.
8. A STARTTLS refusal in the optional lab causes a strict client to abort.

## Assets

| Asset | Consequence of compromise |
|---|---|
| plaintext | loss of confidentiality |
| identity private keys | impersonation and possible session exposure |
| chain/message keys | decryption of a bounded set of messages depending on the key stolen |
| bearer token | unauthorized use of one device's relay permissions |
| public-key directory integrity | peer-key substitution and possible active MITM |
| routing metadata | relationship, timing, size, and activity disclosure |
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

## STRIDE review

| Category | Example | Implemented control | Remaining risk |
|---|---|---|---|
| Spoofing | submit as Alice using Charlie's token, or claim an unused device ID first | sender must equal authenticated device; bundle self-signature | stolen Alice token remains valid until revoked; v1 has no account-backed device enrollment, so name squatting is possible |
| Tampering | flip ciphertext or recipient ID | AES-GCM + AAD; server validation | endpoint malware can alter plaintext before encryption |
| Repudiation | deny device registration or ack | audit event with actor/outcome/resource | audit log is not a legal non-repudiation system |
| Information disclosure | read database | no plaintext/private keys in server schema | metadata remains visible; local state file is sensitive |
| Denial of service | huge frame/ciphertext/counter gap | frame cap, ciphertext cap, rate limit, `MAX_SKIP` | in-memory limiter is per process; distributed limits are deferred |
| Elevation of privilege | BOLA on inbox/ack | every operation binds to authenticated device | account/admin roles do not exist in v1 |

## Key-directory substitution

A bundle self-signature proves that the agreement key is bound to the signing key inside that bundle. It does **not** prove that the directory gave every user the correct bundle. The client therefore pins the first bundle and refuses silent changes. Users can compare the safety number out of band.

A production system should add an account/device model, authenticated device-change events, and eventually key transparency. Trust-on-first-use is a documented limitation, not a complete solution.

## Compromise analysis

### One message key leaks

Only the message protected by that key should be exposed; the message key does not reveal the chain key.

### Current chain key leaks

Past consumed message keys are not derivable from the current chain key, but future keys in that direction can be calculated. This educational protocol has no DH ratchet to recover future secrecy.

### Responder static agreement key leaks

An attacker holding recorded session-init material and the responder's static X25519 private key may reconstruct session roots. This is why the project does not claim full forward secrecy.

### Endpoint is actively compromised

Malware can read plaintext, private keys, screen contents, and future messages. Cryptography cannot protect an endpoint while the attacker controls it.

## Abuse and privacy boundaries

The relay can observe device IDs, sender/recipient routing, timestamps, approximate ciphertext size, IP address at the transport layer, and delivery status. It can drop, delay, duplicate, or reorder envelopes. E2EE does not create anonymity or availability.
