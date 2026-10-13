# ADR-006: Purge ciphertext once a message is delivered

**Status:** Accepted (v2)

v1 kept every ciphertext and session-init forever. The responder's static X25519 key takes part in every session, so a stolen database combined with a later theft of the responder's state file could decrypt every stored session. Keeping data that is no longer needed also contradicts the data-minimisation principle in DPDP and GDPR.

When the recipient acknowledges a message (as delivered or rejected), the relay now nulls the nonce, ciphertext and session-init in the same transaction. It keeps a content-free tombstone: IDs, counters, timestamps, disposition, and a SHA-256 digest of the canonical envelope. Idempotent retries compare digests, so a sender retrying after delivery still gets `duplicate: true`, and a different envelope reusing the same `client_message_id` is still refused. `secure-chat-admin purge` expires undelivered ciphertext after `SECURE_CHAT_UNDELIVERED_TTL_DAYS` (30) and deletes tombstones after `SECURE_CHAT_TOMBSTONE_TTL_DAYS` (90).

Limits: this shortens the window but is not forward secrecy. Ciphertext that is still queued, database backups and storage-level remnants can outlive the purge. Responder forward secrecy needs one-time prekeys (planned post-quantum phase).
