# ADR-007: Quarantine messages that fail processing instead of stopping sync

**Status:** Accepted (v2)

In v1, `sync` processed the inbox in order and stopped at the first exception without acknowledging that message. Any registered device could therefore block another user's inbox permanently, with one envelope for an unknown session, a forged ciphertext, or a replay. `sync` also read only the first page of 100 messages.

Each inbox message is now processed in isolation, and sync keeps reading pages (up to 50 a run, reporting when more are waiting):
- A message that fails parsing, session setup, authentication, replay or skip checks is **quarantined**. The client keeps a content-free record (relay ID, claimed sender, session, counter, reason, SHA-256 of the envelope) and acknowledges it as `rejected` with that reason, so the queue advances and the relay purges the content (ADR-006).
- Messages from a peer whose key changed are **held**: they stay unacknowledged until the user verifies the new safety number. The rest of the inbox still syncs.
- A new session is stored only after its first message authenticates. Commit-after-verify (ADR-005) now covers session creation as well as the ratchet.
- Duplicates are recognised by `(sender, client_message_id)`, which is bound into the AES-GCM associated data. v1 used the relay-assigned message ID, which a relay controls and SQLite even reuses. A replay is never shown twice: the de-duplication cache catches it first, and the receive ratchet rejects it if the cache misses.

A review on 2026-12-22 found that a sender could still grow the reader's state file without limit, and that some conversations could not recover. Since then:
- A session keeps at most 50 keys for skipped messages and forgets the oldest first.
- One peer can open at most 50 sessions with a device. Further ones are refused as `invalid_session_init`. Dropping old sessions instead would be wrong: a malicious relay could then deliver their first message again as new.
- When the first message of a session expires, or more than 50 in a row, nothing after it can be opened. `sync` says so and tells the reader to ask the sender for `send --new-session`.
- `sync` reports how many earlier messages did not arrive.

Limits: quarantine discards the content, so a legitimate message rejected because of local state loss is not recoverable. A peer who really starts a 51st session needs a new device on either side. The rejection reasons are visible to the relay operator, and only as coarse categories.
