# ADR-008: Encrypt the client state file with a passphrase-derived key

**Status:** Accepted (v2)

v1 wrote private identity keys, the bearer token and every chain and skipped message key to a plaintext JSON file, protected only by mode `0600`. Anyone who copied the file (a backup, a synced folder, malware, a shared machine) could impersonate the device and read future messages.

The state is now sealed with **AES-256-GCM** under a 256-bit key derived from a user passphrase with **Argon2id** (RFC 9106's second recommended profile: t=3, 64 MiB, p=4; 16-byte random salt). The file keeps a small plaintext header (format, version, device ID, cipher, KDF parameters, salt), and the header is authenticated as associated data:
- changing any header field, including a KDF downgrade, makes decryption fail;
- KDF parameters are range-checked before deriving, so a planted file cannot demand gigabytes of memory;
- a fresh 96-bit nonce is used on every save, and the derived key is cached for the process so each save does not re-run Argon2.

The passphrase comes from an interactive prompt or `SECURE_CHAT_PASSPHRASE` (for scripts and demos), with a minimum length of 12. A v1 file is refused with a pointer to `migrate-state`, which re-writes it encrypted using an atomic replace.

Limits:
- The protection is only as strong as the passphrase, and an attacker with the file can guess offline at Argon2id cost.
- Python cannot reliably wipe keys from memory.
- Plaintext from v1 may survive in backups or snapshots.
- A production client should keep identity keys in the OS keystore or a hardware-backed key store.
