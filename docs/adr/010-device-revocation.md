# ADR-010: Make device revocation real

**Status:** Accepted (v2)

v1 had a `revoked` column that authentication honoured, but nothing could set it, so a lost or compromised device could not be cut off.

Revocation now has two paths, both through one function:
- **Self-revocation:** `POST /v1/devices/me/revoke` (`secure-chat-client revoke --yes`, reason `retired` or `compromised`).
- **Operator revocation:** `secure-chat-admin revoke-device <id> --reason lost|compromised|retired|policy`, for a device that is no longer in the owner's hands.

Revoking a device:
- makes its bearer token fail immediately;
- closes its open WebSockets (self path) and forgets its WebSocket tickets; whichever path revoked it, a ticket it still holds is refused, because the relay checks the database when a ticket is used;
- purges ciphertext still queued for it (disposition `recipient_revoked`);
- writes an audit event (`self:<reason>` or `operator:<reason>`);
- reserves the device ID permanently, so it cannot be registered again by anyone.

The bundle lookup and sends to that device return **410 Gone**, so peers can tell "revoked" from "unknown". The client records revoked peers, drops their sessions, refuses to send to them, and drops outbox envelopes addressed to them. Messages a revoked device had already queued are quarantined as `sender_revoked` rather than shown, because revocation may mean the device was compromised.

Restoring an older backup does not undo a revocation: `secure-chat-restore` remembers which devices are revoked and revokes them again before the relay starts. On a new host the old database is gone, so the operator has to do it (see the runbook in [DEPLOYMENT.md](../DEPLOYMENT.md#if-you-suspect-the-host-is-compromised)).

Limits: without user accounts, the operator path is the only way to revoke a device you no longer hold. The operator CLI runs in another process, so it cannot close a socket the device already has open. That socket receives nothing further (sends to a revoked device are refused), and the device cannot reconnect; closing it at once needs shared state between processes (Postgres `LISTEN/NOTIFY` or Redis), planned with horizontal scaling. Account-based revocation and new-device alerts are planned for the identity phase. Revocation status is public, which is acceptable because device IDs and bundles already are.
