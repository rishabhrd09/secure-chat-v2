# Architecture and request flow

> Visual version: [`DIAGRAMS.md`](DIAGRAMS.md) (architecture, message flow, crypto pipelines, inbox decisions, WebSocket sign-in, revocation, message lifecycle, module graph, roadmap).

## Trust boundary

```text
┌──────────────────────────┐       HTTPS/WSS       ┌──────────────────────────┐
│ Alice's device           │ ────────────────────► │ Python relay             │
│                          │                       │                          │
│ plaintext                │  opaque envelope      │ device authentication    │
│ private identity keys    │ ────────────────────► │ authorization            │
│ session/ratchet state    │                       │ ciphertext queue          │
└──────────────────────────┘                       │ audit metadata           │
                                                   └────────────┬─────────────┘
                                                                │ opaque envelope
                                                                ▼
                                                   ┌──────────────────────────┐
                                                   │ Bob's device             │
                                                   │                          │
                                                   │ private identity keys    │
                                                   │ session/ratchet state    │
                                                   │ local plaintext          │
                                                   └──────────────────────────┘
```

The client device is trusted for plaintext. The relay is trusted to authenticate, authorize, queue, and deliver, but **not trusted with message content**.

## Component responsibilities

### Client

- generate and retain X25519 agreement and Ed25519 signing private keys;
- sign the public bundle and session-init message;
- pin peer public bundles, and show the safety number at first contact and when keys change;
- derive root and directional chain keys;
- encrypt/decrypt locally;
- retain ratchet state and reject replay;
- persist an exact outbox envelope before network I/O so retries do not reuse or lose key state;
- lock the state file while a command runs, so two commands cannot undo each other's changes;
- show a message, then save, then acknowledge it, so an interruption never loses one;
- in `listen`, treat what comes over the WebSocket as a hint only: messages always go through `sync`.

### FastAPI relay

- register a device's signed public bundle;
- issue one high-entropy bootstrap bearer token and store only its SHA-256 digest;
- bind each message sender to the authenticated device;
- enforce recipient existence, size, idempotency, session counter uniqueness, and basic session-init consistency;
- limit how much one sender can queue, how many devices can register, and how often anyone can ask (v2);
- expose inbox and acknowledgement operations only to the addressed device;
- purge ciphertext and session-init when a message is acknowledged (delivered or rejected), keeping a content-free tombstone with an envelope digest for idempotency (v2);
- issue short-lived, single-use WebSocket tickets, accepted only in the first frame (v2);
- revoke devices on request or by operator command, then purge what was queued to and from them (v2);
- notify a device that a message is available without pushing plaintext;
- log security events without logging secrets or message bodies.

### Database

The schema uses three entities:

- `devices`: public keys, signature, token digest, revocation status, time and reason;
- `encrypted_messages`: routing metadata and opaque protocol bytes until delivery, then a tombstone with disposition, digest and purge time;
- `audit_events`: registrations and refused invites, queued and acknowledged messages, revocations, and denied access to another device's messages. Rows can only be added.

Production uses PostgreSQL 17; SQLite keeps development and most tests simple, and the whole suite also runs on PostgreSQL. Alembic migrations own the schema ([ADR-014](adr/014-migrations-and-least-privilege-database-roles.md)): production runs them as a separate step under a role that owns the schema, and the relay connects as a role that can only read and write rows.

## Session establishment

```text
Alice                                      Bob
─────                                      ───
Fetch and pin Bob's signed public bundle
Generate ephemeral X25519 key eA
shared = X25519(eA_private, Bob_static_public)
Sign session-init with Alice Ed25519 private key

session-init + ciphertext ───────────────► Verify Alice bundle and signature
                                           shared = X25519(Bob_static_private, eA_public)

Both derive:
  root = HKDF(shared, session_id)
  Alice→Bob chain = HKDF(root, "Alice->Bob")
  Bob→Alice chain = HKDF(root, "Bob->Alice")
```

No private key or shared secret crosses the network.

## Per-message encryption

```text
chain key CK₀
   ├── HMAC("message-key")    → MK₀ → AES-GCM(message 0)
   └── HMAC("next-chain-key")→ CK₁

chain key CK₁
   ├── HMAC("message-key")    → MK₁ → AES-GCM(message 1)
   └── HMAC("next-chain-key")→ CK₂
```

AES-GCM authenticates the ciphertext and the associated metadata:

- protocol version;
- client message UUID;
- session UUID;
- sender device;
- recipient device;
- message number.

Changing any authenticated field causes decryption to fail.

## Out-of-order and replay behavior

A message may skip at most `MAX_SKIP=50` numbers. The receiver keeps the keys of skipped messages, at most 50 per session, and forgets the oldest first. A message older than the current chain is accepted only if its skipped key is still present. Once consumed, the key is removed, so the same envelope becomes a replay.

A candidate receive state is computed first. It is committed only after AES-GCM authentication succeeds. This prevents a forged packet from advancing and desynchronizing the ratchet.

## HTTP API

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/v1/devices/register` | register signed public bundle and receive device token; needs `X-Invite-Token` when the relay is invite-only (always in production). `507` when 50 devices are active |
| `GET` | `/v1/devices/{id}/bundle` | retrieve public identity material (needs a device token) |
| `POST` | `/v1/messages` | queue one opaque envelope. `507` while 200 of the sender's messages are undelivered |
| `GET` | `/v1/messages/inbox` | fetch unacknowledged envelopes for authenticated device |
| `POST` | `/v1/messages/{id}/ack` | acknowledge an envelope addressed to that device, optionally as `rejected` with a reason; purges its content. Another device's message is a 404, like a missing one |
| `POST` | `/v1/devices/me/revoke` | permanently revoke the calling device (v2) |
| `POST` | `/v1/ws-ticket` | create a single-use real-time connection ticket |
| `WSS` | `/v1/ws` | after a first-frame `{"type": "auth", "ticket": ...}`, receive `message_available` notifications |

Bundle lookups and sends for a revoked device return `410 Gone`. Operator tasks (`migrate`, `purge`, `revoke-device`) run through `secure-chat-admin` against the database, not the API. `GET /healthz` (liveness) and `GET /readyz` (database reachable) serve the container health checks. Every response from the relay's routes carries an `X-Request-ID` and `Cache-Control: no-store`. An unexpected error becomes a generic 500 inside that middleware, so it carries both; the details go to the log under the same request ID.

## Why TLS is still required

E2EE and TLS protect different boundaries:

- E2EE keeps content hidden from the relay;
- TLS authenticates the relay endpoint and protects registration tokens, public-bundle retrieval, routing metadata, and ciphertext against ordinary network manipulation.

The deployment puts Caddy in front of the relay: TLS 1.3 only, X25519MLKEM768 (hybrid post-quantum) key exchange preferred, HSTS, and a body-size limit ([ADR-012](adr/012-single-host-aws-deployment.md), [DEPLOYMENT.md](DEPLOYMENT.md)). The client refuses to send credentials over plain HTTP except to localhost, where the development relay listens.
