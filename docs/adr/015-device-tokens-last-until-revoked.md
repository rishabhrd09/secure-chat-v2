# ADR-015: Device tokens last until the device is revoked

**Status:** Accepted (v2, foundation)

A device receives one bearer token when it registers and sends it with every request. Tokens have no expiry date. A review asked whether they should.

## Decision

Keep each token valid until its device is revoked, and make that safe:

- **A token names a device, not a login.** No account or password stands behind it that could issue a fresh one, so a token that expired would lock its device out for good.
- **It cannot be guessed or read from the relay.** It holds 256 random bits, and the relay stores only its SHA-256 digest, so a copy of the database yields no usable token.
- **It travels only over TLS 1.3.** The client refuses plain HTTP to anything but localhost.
- **At rest it is encrypted** together with the device's private keys, in the Argon2id and AES-256-GCM state file (ADR-008). Whoever can read it there can read the keys as well.
- **It never reaches a log.** The relay logs no headers, Caddy redacts `Authorization`, and the rehearsal searches every container log for tokens.
- **Revocation ends it at once** (ADR-010): the token stops working, unused WebSocket tickets are refused, ciphertext queued for the device is purged, and on self-revocation its open sockets close.

## Consequences

- A stolen token works until someone revokes the device. The thief can fetch the device's queued ciphertext but not decrypt it, acknowledge messages so that the device never sees them, submit envelopes in its name that the relay or the recipient rejects (they need the device's keys), and revoke the device. The token gives no access to message content.
- Nothing tells the owner that the token is being used elsewhere. Device lists and new-device alerts need accounts.
- Replacing a token without registering again (rotation) is not built. It is small, and comes first if it is needed.
- Accounts in the identity phase bring short-lived access tokens bound to the device's key (DPoP), which the device refreshes itself. This decision covers the foundation until then.
