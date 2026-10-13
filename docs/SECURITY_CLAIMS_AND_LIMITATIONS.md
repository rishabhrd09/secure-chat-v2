# Security claims and limitations

## Claims supported by code and tests

- public bundles and session-init key shares are authenticated with Ed25519 signatures;
- X25519 establishes shared secret material without transmitting private values;
- HKDF separates the root from directional chain keys;
- every message uses a new HMAC-derived AES-GCM key;
- sender, recipient, session, UUID, version, and message number are authenticated as AAD;
- a failed authentication tag does not advance live receive state;
- replayed or already-consumed messages are rejected;
- bounded skipped-key processing supports ordinary out-of-order delivery;
- the API stores ciphertext, not plaintext;
- bearer authorization binds message send/inbox/ack to a device;
- duplicate client UUIDs are idempotent and conflicting counters are rejected;
- WebSocket tickets are single-use and an explicit Origin allowlist is applied;
- the TLS lab requires a trusted private CA, client certificate, hostname match, and TLS 1.3.

## Claims intentionally not made

- not Signal, X3DH, PQXDH, Double Ratchet, MLS, or any interoperable protocol;
- not independently audited;
- no full forward secrecy or post-compromise security;
- no secure account recovery, multi-device accounts, or key transparency;
- no authenticated user-account enrollment: the first registrant can claim an unused device ID;
- no protection from compromised endpoints;
- no metadata anonymity;
- no perfect key deletion in Python or on general-purpose filesystems;
- no distributed abuse prevention or high-availability deployment;
- no claim that a JSON file with mode `0600` equals an OS-backed keystore.

## Why AES-GCM is appropriate here

AES-GCM is an AEAD construction: it provides confidentiality and an authentication tag. A random 96-bit nonce is generated for each independently derived message key. Since each message key is used once, nonce collision risk is already highly constrained; random nonces also keep the envelope explicit and easy to inspect.

## Why the raw X25519 result is not used directly

The raw key-agreement output is input key material. HKDF converts it into a root key tied to the session UUID and then derives independent Alice→Bob and Bob→Alice chains. Key separation prevents the same bytes from being reused for unrelated cryptographic roles.

## Why the relay verifies the session-init signature

The client must verify it because the client is the security endpoint. The relay also verifies basic consistency and the signature to reject malformed or spoofed session-init messages early. This is defense in depth; it does not give the relay plaintext access.

## Production path

A production version should preserve the service and product-security work while replacing `crypto/session.py` with a reviewed secure-messaging client protocol. It must also add:

- authenticated account and device enrollment so public device IDs cannot be squatted;
- account/device authorization and revocation;
- OS-backed client key storage;
- asynchronous prekeys and full ratcheting;
- recovery and device-change UX;
- key transparency or a comparable directory-integrity mechanism;
- independent protocol/security review;
- production TLS, secrets management, logging controls, abuse controls, backups, incident response, and privacy review.
