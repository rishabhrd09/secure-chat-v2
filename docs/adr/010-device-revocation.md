# ADR-010: Make device revocation real

**Status:** Accepted (v2)

v1 had a `revoked` column that authentication honoured, but nothing could set it, so a lost or compromised device could not be cut off.

Revocation now has two paths, both through one function:
- **Self-revocation:** `POST /v1/devices/me/revoke` (`secure-chat-client revoke --yes`, reason `retired` or `compromised`).
- **Operator revocation:** `secure-chat-admin revoke-device <id> --reason lost|compromised|retired|policy`, for a device that is no longer in the owner's hands.

Revoking a device takes three steps, in this order:
1. **Cut it off.** Its bearer token fails from now on, an audit event records it (`self:<reason>` or `operator:<reason>`), and its device ID is reserved permanently, so nobody can register it again. This is committed on its own.
2. **Close its connections.** Its open WebSockets are closed (self path) and its WebSocket tickets forgotten. Whichever path revoked it, a ticket it still holds is refused, because the relay checks the database when a ticket is used.
3. **Purge its queue,** both the messages sent to it (disposition `recipient_revoked`) and those it sent (`sender_revoked`).

The order matters. The purge used to come first, in the same transaction and all in memory, so a queue that was large enough made the revocation fail, and a stolen token stayed alive. Now a failed purge changes nothing about the revocation, and the hourly purge catches up. That also covers a message that was sent at the very moment of the revocation.

What the device sent is purged because no client would show it: revocation may mean that a thief wrote it. It also keeps the storage limit (ADR-006) honest. Otherwise one person could queue as much as allowed, revoke the device, register the next one, and start again.

The bundle lookup and sends to that device return **410 Gone**, so peers can tell "revoked" from "unknown". The client records revoked peers, drops their sessions, refuses to send to them, and drops outbox envelopes addressed to them. A message from a revoked device that still arrives, because it was already on its way or the relay is dishonest, is quarantined as `sender_revoked` rather than shown.

Restoring an older backup does not undo a revocation: `secure-chat-restore` remembers which devices are revoked and revokes them again before the relay starts. On a new host the old database is gone, so the operator has to do it (see the runbook in [DEPLOYMENT.md](../DEPLOYMENT.md#if-you-suspect-the-host-is-compromised)).

Limits: without user accounts, the operator path is the only way to revoke a device you no longer hold. The operator CLI runs in another process, so it cannot close a socket the device already has open. That socket receives nothing further (sends to a revoked device are refused), and the device cannot reconnect; closing it at once needs shared state between processes (Postgres `LISTEN/NOTIFY` or Redis), planned with horizontal scaling. Account-based revocation and new-device alerts are planned for the identity phase. Revocation status is public, which is acceptable because device IDs and bundles already are.
