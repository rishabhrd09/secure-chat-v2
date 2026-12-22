# ADR-013: Invite-only registration and a members-only key directory

**Status:** Accepted (v2, Phase 1)

Before deployment, anyone who could reach the relay could register a device, and anyone could read any device's public bundle. On the internet that means strangers fill the database, squat device IDs, and enumerate who uses the service.

## Decision

- A production relay requires `SECURE_CHAT_INVITE_TOKEN`, a shared secret of at least 32 characters. The relay refuses to start without it. The client sends it in the `X-Invite-Token` header, reading it from `SECURE_CHAT_INVITE_TOKEN` or a hidden prompt, never from a command-line argument.
- The check runs **before the body is read**. It is a dependency of a route that declares no body; the route parses the body itself, after the gate. FastAPI decodes a declared JSON body before it runs any dependency, so declaring one would let malformed JSON reach the parser unaudited, which an independent review caught. An outsider gets the same 403 for malformed JSON, an invalid bundle, a taken device ID or a wrong token, and cannot probe validation or learn which IDs exist.
- The comparison is constant time over SHA-256 digests, so neither the token's content nor its length leaks through timing.
- Registration has its own per-IP limit (10 a minute by default), tighter than the general limit, because it is the only unauthenticated write. Every wrong or missing invite is an audit event (`denied_invite`) and a JSON log line, ready for a detection rule in Phase 3. Requests over the rate limit are refused before that check, so only the access log records them.
- A relay takes at most 50 active devices (`SECURE_CHAT_MAX_ACTIVE_DEVICES`), so a leaked invite cannot fill the database. Whoever has it can take all the places, though, until the operator rotates it and revokes those devices.
- Bundle lookups need a device token. Only members can read members' keys.
- Caddy drops the header from its access log. The rehearsal's leak gate found it logged in plaintext (Caddy redacts only standard credential headers), and the gate now keeps it out.

## Consequences

- One shared token is coarse: it cannot say who invited whom, and rotating it affects everyone who has not registered yet (registered devices are unaffected). Rotation is one SSM write plus a deploy. The relay is recreated automatically because a hash of its secrets is a container label.
- Real per-user invitations, accounts and device enrollment come with the identity phase (OIDC, device-bound tokens). This ADR is the stopgap that makes a public deployment safe until then.
- In development the token is optional, so the tests and the demo stay simple.
