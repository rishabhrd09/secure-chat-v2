# Audit of the college assignment and advanced extension

## What the college project taught correctly

The original assignment has a valuable security narrative:

1. create a private certificate authority and Alice/Bob identities;
2. establish a TCP connection and negotiate a STARTTLS-style upgrade;
3. use TLS with mutual certificate authentication;
4. demonstrate a downgrade attack when the client accepts cleartext fallback;
5. demonstrate that a compromised CA can issue believable forged certificates and enable active MITM.

Those are strong concepts. The problem was not the learning goal; it was that the implementation reflected assignment-era shortcuts that should not be presented as production-quality code.

## Findings in `secure_chat_app.py`

| Finding | Why it matters | Refactor decision |
|---|---|---|
| `recv(1024)` is treated as one message | TCP does not preserve application message boundaries; data can be split or coalesced | Added a bounded four-byte length-prefixed framing layer |
| `send()` is used directly | `send()` may write fewer bytes than requested | Use `sendall()` through one framing function |
| `check_hostname = False` | A valid certificate for the wrong name may be accepted | Hostname/SAN validation is mandatory in the TLS client |
| The client does not clearly load the private CA trust anchor | Certificate verification can be incomplete or depend on unrelated system roots | Both contexts explicitly load the project CA |
| `server_hostname` uses the local machine name | It must express the intended remote service identity | CLI separates `connect_host` from `server_name` |
| cleartext fallback is accepted | Enables STARTTLS stripping | Strict abort is the default; legacy fallback exists only as an explicit lab switch |
| process-wide flags and `os._exit()` | Causes abrupt shutdown and brittle concurrency | Deterministic one-exchange lab and context-managed sockets |
| no timeout, frame cap, or graceful failure model | A peer can block indefinitely or advertise excessive data | Timeouts, maximum frame size, typed exceptions |
| unused `pyOpenSSL` imports | Adds obsolete complexity and dependency risk | Standard-library `ssl` only |
| private keys/certificates are committed | Normalizes dangerous secret handling | Generated keys are ignored and created locally by script |

## Findings in `secure_chat_interceptor.py`

The interceptor correctly illustrates two different failures:

- **downgrade:** the attacker says TLS is unsupported and reads legacy plaintext;
- **CA compromise:** the attacker presents forged Alice/Bob certificates that chain to a trusted root.

The refactor keeps only the safe local downgrade demonstration. It does not distribute a general-purpose interception tool or committed CA private key. The CA-compromise lesson is documented and tested conceptually: PKI cannot protect a relying party after its trusted issuer's key has been stolen.

## What the advanced 2026 extension improved

The advanced extension already corrected several important issues:

- deterministic length-prefixed framing;
- TLS 1.3 only;
- mutual certificate authentication;
- explicit private-CA trust;
- hostname validation;
- strict downgrade abort;
- generated PKI and a substantial test suite.

These improvements were retained in the optional TLS lab.

## What was removed from the advanced extension

The extension also bundled NIDS, post-quantum labs, general cryptography exercises, broad PKI teaching tools, packet-capture infrastructure, a malicious container lab, and a large documentation site. Those are useful as coursework, but they make one GitHub project look like a collection of unrelated demonstrations.

For the target career transition, the better signal is:

> one coherent secure product, a clear threat model, a small reviewable codebase, meaningful negative tests, and honest security claims.

## Important correction to the advanced PKI script

The advanced script gave ECDSA leaf certificates `keyEncipherment`. ECDSA certificates are used for signatures, not RSA-style key encipherment. The new script uses `digitalSignature` plus `serverAuth,clientAuth` extended key usages.

## Important operational correction

TLS key logging can help decrypt a local Wireshark capture, but the key log contains session secrets. This project enables it only when an explicit `--keylog` path is provided in the isolated lab. It is never enabled by an environment variable in the main application and must not be used in production.
