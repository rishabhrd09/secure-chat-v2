# ADR-004: Persist the exact outbox envelope before network I/O

**Status:** Accepted

Encryption advances the sending chain. If the process crashes after advancing but before the server accepts the message, generating a second envelope could lose or misuse state. The client first stores the advanced state and exact idempotent envelope, then transmits it. Retries reuse that envelope.
