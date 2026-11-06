# Security policy

This repository is an educational portfolio project. A personal deployment may be running (see `docs/DEPLOYMENT.md`), but it is not a service for others to rely on.

Please report suspected vulnerabilities privately, through GitHub: on the repository's **Security** tab, choose **Report a vulnerability**. Only the owner sees the report. Do not open a public issue or publish a working exploit against a live deployment. Include the affected component, reproduction steps, security impact, and a suggested remediation when possible.

Never submit real credentials, private keys, message plaintext, bearer tokens, or database dumps in an issue. Generated client state and `tls_lab/pki/out/` are intentionally git-ignored.

The following are documented limitations rather than undisclosed vulnerabilities:

- the Python E2EE protocol is not Signal-compatible and lacks a full Double Ratchet;
- the responder uses a static X25519 identity key during session establishment, so there is no responder forward secrecy;
- the server observes routing metadata and coarse rejection reasons;
- the CLI's encrypted state file (Argon2id + AES-256-GCM) is not an OS keystore and is only as strong as its passphrase;
- purged ciphertext may survive in database backups or storage;
- any holder of the shared invite token can register an unused device ID (there are no accounts yet);
- the in-process rate limiter is not distributed across multiple API workers;
- the deployment is a single host with daily backups, not a highly available service.

See `docs/SECURITY_CLAIMS_AND_LIMITATIONS.md` for the full list.
