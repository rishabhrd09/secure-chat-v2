# ADR-008: Encrypt the client state file with a passphrase-derived key

**Status:** Accepted (v2)

v1 wrote private identity keys, the bearer token and every chain and skipped message key to a plaintext JSON file, protected only by mode `0600`. Anyone who copied the file (a backup, a synced folder, malware, a shared machine) could impersonate the device and read future messages.

The state is now sealed with **AES-256-GCM** under a 256-bit key derived from a user passphrase with **Argon2id** (RFC 9106's second recommended profile: t=3, 64 MiB, p=4; 16-byte random salt). The file keeps a small plaintext header (format, version, device ID, cipher, KDF parameters, salt), and the header is authenticated as associated data:
- changing any header field, including a KDF downgrade, makes decryption fail;
- KDF parameters are range-checked before deriving, so a planted file cannot demand gigabytes of memory;
- a fresh 96-bit nonce is used on every save, and the derived key is cached for the process so each save does not re-run Argon2.

The passphrase comes from an interactive prompt or `SECURE_CHAT_PASSPHRASE` (for scripts and demos), with a minimum length of 12. It is normalised (NFKC) first, so that the same accented letter opens the file from any keyboard. Plaintext files are refused.

Every save writes a new file and moves it into place, so a crash leaves the old state or the new one, never half of one. A command rewrites the whole state, so it holds an operating-system lock (on a file beside the state, which is never replaced) until it is done. Without the lock, a `send` and a `sync` at the same time undid each other's changes.

Limits:
- The protection is only as strong as the passphrase, and an attacker with the file can guess offline at Argon2id cost.
- Python cannot reliably wipe keys from memory.
- A production client should keep identity keys in the OS keystore or a hardware-backed key store.
