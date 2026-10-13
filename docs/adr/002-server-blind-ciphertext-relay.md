# ADR-002: The relay stores opaque ciphertext only

**Status:** Accepted

Encryption and decryption happen on client devices. The relay stores public bundles, routing metadata, and encrypted envelopes, but no client private key, message plaintext, or server content-encryption key. This creates a clear, testable trust boundary.
