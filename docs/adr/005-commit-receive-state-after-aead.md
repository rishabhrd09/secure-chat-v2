# ADR-005: Commit receive ratchet state only after AEAD success

**Status:** Accepted

A forged high message number must not force the live chain to advance. The receiver derives a candidate state, attempts AES-GCM authentication, and commits the candidate only if verification succeeds.
