# ADR-005: Commit receive ratchet state only after AEAD success

**Status:** Accepted

A forged high message number must not force the live chain to advance. The receiver derives a candidate state, attempts AES-GCM authentication, and commits the candidate only if verification succeeds.

Then the client shows the message, saves the state and acknowledges the message, in this order. If it stops in between, the message is shown again at the next `sync`, or recognised as already shown. Saving before showing could lose it: the key would be gone and nobody would have read the text.
