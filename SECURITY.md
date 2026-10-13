# Security policy

This repository is an educational portfolio project, not a hosted production service.

Please report suspected vulnerabilities privately to the repository owner rather than publishing working exploits against a live deployment. Include the affected component, reproduction steps, security impact, and a suggested remediation when possible.

Never submit real credentials, private keys, message plaintext, bearer tokens, or database dumps in an issue. Generated client state and `tls_lab/pki/out/` are intentionally git-ignored.

The following are documented limitations rather than undisclosed vulnerabilities:

- the Python E2EE protocol is not Signal-compatible and lacks a full Double Ratchet;
- the responder uses a static X25519 identity key during session establishment;
- the server observes routing metadata;
- the CLI stores development keys in a local mode-0600 JSON file instead of an OS keystore;
- the in-process rate limiter is not distributed across multiple API workers.
