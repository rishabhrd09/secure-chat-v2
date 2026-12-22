# ADR-006: Purge ciphertext once a message is delivered

**Status:** Accepted (v2)

v1 kept every ciphertext and session-init forever. The responder's static X25519 key takes part in every session, so a stolen database combined with a later theft of the responder's state file could decrypt every stored session. Keeping data that is no longer needed also contradicts the data-minimisation principle in DPDP and GDPR.

When the recipient acknowledges a message (as delivered or rejected), the relay now nulls the nonce, ciphertext and session-init in the same transaction. It keeps a content-free tombstone: IDs, counters, timestamps, disposition, and a SHA-256 digest of the canonical envelope. Idempotent retries compare digests, so a sender retrying after delivery still gets `duplicate: true`, and a different envelope reusing the same `client_message_id` is still refused. `secure-chat-admin purge` expires undelivered ciphertext after `SECURE_CHAT_UNDELIVERED_TTL_DAYS` (30) and deletes tombstones after `SECURE_CHAT_TOMBSTONE_TTL_DAYS` (90).

A review on 2026-12-22 found that one registered device could fill the disk with messages nobody fetched, and that purging a large queue loaded all of it into memory. Since then:
- One sender can have at most 200 undelivered messages (`SECURE_CHAT_MAX_UNDELIVERED_PER_SENDER`), and a relay at most 50 active devices (`SECURE_CHAT_MAX_ACTIVE_DEVICES`). Together they keep the queue under 2 GB: 200 × 50 messages of at most 175 KB. Beyond a limit the relay answers 507, not a 4xx, so the client keeps the message and sends it later.
- The purge works through the queue in batches of 500 messages, each in its own transaction, and loads none of them. With 2,000 messages of the largest size (348 MB) it took 0.2 s on PostgreSQL 17, and no statement longer than 0.05 s.

Limits: this shortens the window but is not forward secrecy. Ciphertext that is still queued, database backups and storage-level remnants can outlive the purge. Responder forward secrecy needs one-time prekeys (planned post-quantum phase). A delivered message still leaves about 1 KB of metadata: its tombstone for 90 days, and its audit rows for good.
