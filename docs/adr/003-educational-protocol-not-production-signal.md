# ADR-003: Keep the Python protocol educational

**Status:** Accepted

The Python implementation uses standard primitives to teach key agreement, signatures, KDFs, AEAD, replay handling, and ratchet state. It is not described as Signal-compatible or production-ready. A later production track must use a reviewed protocol implementation and external security review.
