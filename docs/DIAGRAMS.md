# Secure Chat v2 in diagrams

These diagrams render on GitHub (Mermaid). They describe the code as of Phase 1 of the [v2 roadmap](V2_ROADMAP.md): the Phase 0 application plus its production deployment. For the reasoning behind each design choice, follow the ADR links.

## 1. System architecture

Plaintext and private keys exist only on the two devices. The relay routes ciphertext and authorizes every request, and it deletes the ciphertext once the message is delivered.

```mermaid
flowchart LR
  subgraph alice["Alice's device"]
    direction TB
    a_cli["CLI commands"] ~~~ a_crypto["Crypto core"] ~~~ a_state[("Encrypted state file")] ~~~ a_quarantine["Quarantine"]
  end
  subgraph relay["Relay (FastAPI)"]
    direction TB
    r_routes["Routes + validation"] ~~~ r_auth["Auth + tickets"] ~~~ r_purge["Purge + revocation"] ~~~ r_ws["WebSocket hub"]
  end
  subgraph bob["Bob's device"]
    direction TB
    b_cli["CLI commands"] ~~~ b_crypto["Crypto core"] ~~~ b_state[("Encrypted state file")] ~~~ b_quarantine["Quarantine"]
  end
  database[("PostgreSQL<br/>devices · messages · audit")]
  operator["secure-chat-admin<br/>purge · revoke-device"]
  alice -- "HTTPS: send" --> relay
  relay -- "HTTPS + WSS: inbox, hints" --> bob
  relay --> database
  operator --> database
```

## 2. The life of one message

Alice saves the envelope before sending ([ADR-004](adr/004-persist-outbox-before-network-send.md)). Bob shows a message and saves state only after it verifies ([ADR-005](adr/005-commit-receive-state-after-aead.md)). Bob's acknowledgement makes the relay delete the ciphertext ([ADR-006](adr/006-purge-ciphertext-after-delivery.md)).

```mermaid
sequenceDiagram
  autonumber
  participant A as Alice (client)
  participant R as Relay
  participant D as Database
  participant B as Bob (client)
  A->>A: Derive a one-time message key and encrypt (AES-256-GCM, header as AAD)
  A->>A: Save the envelope to the encrypted outbox first
  A->>R: POST /v1/messages with the bearer token
  R->>R: Check sender, recipient, size, session-init signature and digest
  R->>D: Store the ciphertext and the envelope digest
  R-->>B: WebSocket hint (message_available)
  B->>R: GET /v1/messages/inbox, every page
  R-->>B: Opaque envelopes
  B->>B: Verify and decrypt, show, then save state
  B->>R: POST /v1/messages/ID/ack (delivered)
  R->>D: Purge the ciphertext and keep a content-free tombstone
```

## 3. Cryptography: two pipelines

Every message gets a single-use key from the HMAC ratchet. The local state file is sealed with a key derived from the user's passphrase ([ADR-008](adr/008-encrypt-local-state-at-rest.md)). In both pipelines the header is authenticated, so editing it makes decryption fail.

```mermaid
flowchart TB
  subgraph per_message["Every message"]
    direction TB
    k1["Signed key agreement<br/>X25519, signed with Ed25519"] --> k2["HKDF root key<br/>salted with the session ID"]
    k2 --> k3["Two directional chains<br/>Alice to Bob, Bob to Alice"]
    k3 --> k4["HMAC ratchet step<br/>a new key per message"]
    k4 --> k5["AES-256-GCM<br/>header bound as AAD"]
  end
  subgraph at_rest["State file at rest"]
    direction TB
    s1["Passphrase<br/>12 characters or more"] --> s2["Argon2id<br/>t=3, 64 MiB, p=4, random salt"]
    s2 --> s3["256-bit file key<br/>derived once per run"]
    s3 --> s4["AES-256-GCM<br/>header bound as AAD"]
    s4 --> s5[("Encrypted state file")]
  end
```

## 4. How sync judges each inbox message

This is the poison-message defence ([ADR-007](adr/007-quarantine-poison-messages.md)). One bad envelope can no longer block the inbox.

```mermaid
flowchart TD
  incoming(["Inbox message"]) --> parse{{"Parse envelope"}}
  parse -- malformed --> quarantine[["Quarantine<br/>drop content, ack as rejected"]]
  parse -- ok --> seen{{"Seen before?<br/>sender + client_message_id"}}
  seen -- yes --> duplicate["Ack quietly<br/>never shown twice"]
  seen -- no --> sender{{"Sender status"}}
  sender -- key changed --> hold["Hold<br/>until the safety number is verified"]
  sender -- revoked --> quarantine
  sender -- pinned --> decrypt{{"Session and decrypt"}}
  decrypt -- "unknown session, bad init, over 50 sessions,<br/>bad tag, replay, skip limit" --> quarantine
  decrypt -- verified --> deliver["Show, save state,<br/>ack as delivered"]
```

## 5. WebSocket sign-in

The single-use ticket never appears in a URL, so it cannot leak through proxy logs or browser history ([ADR-009](adr/009-websocket-ticket-in-first-frame.md)).

```mermaid
sequenceDiagram
  participant C as Client
  participant R as Relay
  C->>R: POST /v1/ws-ticket with the bearer token
  R-->>C: Single-use ticket, valid for 60 s
  C->>R: Open /v1/ws with no secrets in the URL
  alt Foreign Origin, ticket in the URL, or over the per-IP limit
    R--xC: HTTP 403, the socket never opens
  else Accepted
    C->>R: First frame with type auth and the ticket
    alt Valid ticket within 5 s
      R-->>C: ready
      R-->>C: message_available hints
    else Missing, malformed, reused or expired ticket
      R--xC: Close with code 1008
    end
  end
```

## 6. Device revocation

Self-revocation and operator revocation run through one function ([ADR-010](adr/010-device-revocation.md)). It cuts the device off first. The queue is purged afterwards, so a large one can neither delay the revocation nor undo it.

```mermaid
flowchart LR
  self["The device itself<br/>POST /v1/devices/me/revoke"] --> revoke["revoke_device()"]
  ops["An operator<br/>secure-chat-admin revoke-device"] --> revoke
  revoke --> token["Token rejected<br/>401"]
  revoke --> audit["Audit event<br/>who and why"]
  revoke --> reserve["Device ID<br/>reserved forever"]
  revoke --> gone["Peers get 410 Gone<br/>on bundle and send"]
  revoke -- then --> purge["Messages queued to it<br/>and from it purged"]
  gone --> clients["Clients drop its sessions,<br/>refuse to send to it,<br/>quarantine what still arrives"]
```

## 7. What the relay keeps about a message

A queued message holds ciphertext and the session-init. A message in any of the five purged states keeps only a content-free tombstone: IDs, counters, timestamps, the disposition and the envelope digest. The tombstone lets retries stay idempotent.

```mermaid
stateDiagram-v2
  direction LR
  [*] --> Queued: relay accepts the envelope
  state Purged {
    Delivered
    Rejected
    Expired
    RecipientRevoked
    SenderRevoked
  }
  Queued --> Delivered: recipient acks
  Queued --> Rejected: acked as rejected
  Queued --> Expired: no ack in 30 days
  Queued --> RecipientRevoked: recipient revoked
  Queued --> SenderRevoked: sender revoked
  Purged --> [*]: tombstone deleted after 90 days
```

## 8. Module dependencies

Arrows point from a module to what it imports. Boxes with several names group modules at the same level. Edges that skip a level are left out for readability: several modules import the crypto helpers (`identity`, `encoding`) directly, and the routers use `models.py` and the audit log themselves. The TLS lab is self-contained.

```mermaid
flowchart TB
  subgraph client_pkg["client/"]
    direction TB
    cli["cli.py"] --> listen["listen.py"]
    cli & listen --> api_client["api_client.py"] & store["store.py"]
    cli & listen & api_client --> terminal["terminal.py"]
  end
  subgraph api_pkg["api/"]
    direction TB
    app["app.py<br/>assembles the relay"] --> edge["middleware · errors"]
    app --> routers["routers/<br/>health · devices · messages · notifications"]
    app --> services & guards
    routers --> deps["dependencies.py<br/>session · caller · shared state"]
    routers --> schemas["schemas.py"]
    routers --> services["delivery · inbox · registration<br/>revocation · retention"] --> schemas
    deps --> guards["auth · tickets<br/>rate_limit · websockets"]
    admin["admin.py<br/>operator CLI"] --> services
    services & edge --> ops["audit · logs"]
    edge & services --> guards
    app & admin & routers --> db["db.py<br/>+ migrations/"]
    guards & services & schemas & ops & db --> models["models.py"]
  end
  subgraph crypto_pkg["crypto/"]
    direction TB
    session["session.py"] --> ratchet["ratchet.py"] --> kdf["kdf.py"]
    session --> identity["identity.py"] --> encoding["encoding.py"]
  end
  subgraph tls_pkg["tls_lab/ (standalone)"]
    direction TB
    tls_cli["cli.py"] --> peer["peer.py"] --> contexts["contexts.py"]
    peer --> framing["framing.py"]
  end
  shared["config.py · dispositions.py · wire.py"]
  cli & store & api_client --> session
  services & schemas & edge --> session
  client_pkg & api_pkg --> shared
```

## 9. Roadmap

```mermaid
flowchart TB
  subgraph early["Weeks 1-5: credibility"]
    direction LR
    p0["0 · Fix the five gaps<br/>done"] --> p1["1 · Deploy on AWS<br/>built, rehearsed"] --> p2["2 · Automation and signing<br/>partly done"]
  end
  subgraph middle["Weeks 6-12: what target teams ask for"]
    direction LR
    p3["3 · Detection and response"] --> p4["4 · AI agent security"] --> p5["5 · Identity and API"]
  end
  subgraph late["Weeks 13-17: depth"]
    direction LR
    p6["6 · Post-quantum E2EE"] --> p7["7 · Anonymous sending"]
  end
  early --> middle --> late
  classDef done stroke-width:3px
  classDef partly stroke-width:2px,stroke-dasharray:5 3
  class p0 done
  class p1,p2 partly
```

## 10. Production deployment

One host on AWS, built by Terraform ([ADR-012](adr/012-single-host-aws-deployment.md)). Only Caddy can reach the internet. The relay and Postgres sit on internal networks, and the relay's database role cannot change the schema ([ADR-014](adr/014-migrations-and-least-privilege-database-roles.md)).

```mermaid
flowchart TB
  client["Clients<br/>HTTPS and WSS"]
  subgraph aws["AWS, ap-south-1"]
    direction TB
    subgraph host["EC2 host: no SSH, IMDSv2 hop limit 1"]
      direction LR
      caddy["Caddy<br/>TLS 1.3, X25519MLKEM768"] -- "app network<br/>(internal)" --> relay["Relay<br/>read-only, non-root"]
      relay -- "db network<br/>(internal)" --> pg[("PostgreSQL 17<br/>owner and app roles")]
      migrate["migrate<br/>one-shot, owner role"] --> pg
    end
    subgraph services["Reached with the instance role"]
      direction LR
      s3[("S3 + KMS<br/>config, backups, flow logs")] ~~~ ssm["SSM + KMS<br/>secrets"] ~~~ sns["SNS<br/>alert emails"]
    end
    host -. "config, backups, secrets" .-> services
  end
  client --> caddy
```

## 11. Release and deploy pipeline

CI pins, scans and rehearses every change before it merges, and release images are scanned on both platforms before they are signed. The scanner's job can neither push nor sign. A release runs every CI check on its commit before it builds. One gap remains: the server does not verify image signatures yet. Secrets never pass through CI.

```mermaid
flowchart TB
  subgraph every["Every push and pull request (jobs run in parallel)"]
    direction LR
    push["Push"] --> tests["Tests on SQLite and Postgres<br/>lint, types, audits"]
    push --> scans["Image and IaC scans"]
    push --> rehearsal["Production rehearsal<br/>smoke, isolation, restore, rotation, leaks, crashes"]
  end
  subgraph release["A release tag"]
    direction LR
    ci["Every CI job<br/>on that commit"] --> build["Build amd64 + arm64<br/>SBOM, provenance"]
    build --> scan{{"Scan the pushed digest<br/>on both platforms"}}
    scan -- clean --> sign["cosign keyless<br/>signature"]
    scan -- "fixable high<br/>or critical" --> stop["Not signed"]
  end
  subgraph deploy["Deploy"]
    direction LR
    tf["terraform apply<br/>relay_image = digest"] --> host["secure-chat-deploy<br/>backup, migrate, recreate"]
  end
  every --> release --> deploy
```

## Technology stack

| Layer | Tools |
|---|---|
| Language | Python 3.12 (3.11 minimum) |
| Relay service | FastAPI, Uvicorn, Pydantic v2, SQLAlchemy 2, Alembic; PostgreSQL 17 in production, SQLite in development |
| Client | argparse CLI, httpx, websockets, getpass |
| Cryptography | pyca/cryptography (X25519, Ed25519, HKDF-SHA256, HMAC-SHA256, AES-256-GCM), argon2-cffi (Argon2id) |
| TLS lab | Python `ssl`, OpenSSL PKI script, TLS 1.3, mutual TLS |
| Testing | pytest with coverage, FastAPI TestClient driving the real CLI code, the suite on PostgreSQL, a remote smoke test, a production-stack rehearsal |
| Security tooling | ruff, mypy, bandit, pip-audit, CodeQL, gitleaks, Trivy (image and IaC), ShellCheck, actionlint, zizmor |
| Delivery | Docker (Alpine, hash-locked wheels), Docker Compose, Caddy, GitHub Actions, GHCR, cosign, Dependabot |
| Cloud | AWS (EC2 Graviton, VPC, IAM, KMS, S3, SSM, ECR, VPC flow logs, CloudWatch, SNS, Budgets), Terraform, DuckDNS, Let's Encrypt |
| Planned | OpenSearch, Sigma, Semgrep, ZAP, Keycloak, MCP SDK, ML-KEM-768 in the E2EE layer |

## Topics covered, and where to find them

| Area | Topics | Code | Tests |
|---|---|---|---|
| Cryptography | X25519, Ed25519, HKDF key separation, HMAC ratchet, AES-256-GCM with AAD, replay and skipped keys, commit-after-verify, safety numbers | `crypto/` | `test_crypto.py` |
| Key storage | Argon2id, authenticated file header, bounded KDF parameters, atomic writes, file locking | `client/store.py` | `test_state_encryption.py` |
| Network security | TLS 1.3, mutual TLS, private PKI and SAN checks, STARTTLS downgrade and strict abort, TCP framing | `tls_lab/` | `test_tls_lab.py`, `test_framing.py` |
| WebSocket security | Origin allowlist, single-use tickets, first-frame auth, auth timeout, hints without content | `api/routers/notifications.py`, `api/tickets.py`, `client/listen.py` | `test_websocket.py`, `test_listen.py` |
| API security | Object-level authorization, sender binding, strict validation, size and rate limits, idempotency | `api/routers/`, `api/delivery.py`, `api/schemas.py` | `test_api.py` |
| Abuse resistance | Poison-message quarantine, held key changes, AEAD-bound de-duplication, escaped terminal output | `client/cli.py`, `client/terminal.py` | `test_poison_messages.py`, `test_terminal.py` |
| Data protection | Purge on delivery, TTLs, tombstones, content-free records | `api/retention.py` | `test_retention.py` |
| Device lifecycle | Self and operator revocation, 410 semantics, reserved IDs | `api/revocation.py` | `test_revocation.py` |
| Resource limits | Undelivered messages per sender, active devices, failed sign-ins, WebSocket frames, page sizes | `api/delivery.py`, `api/registration.py`, `api/dependencies.py` | `test_limits.py` |
| Secure engineering | STRIDE, compromise table, ADRs, tests that fail on v1, CI gates | `docs/`, `.github/workflows/ci.yml` | the whole suite |
| Production hardening | Fail-closed production settings, invite-only registration, request IDs, JSON audit logs, body limits, probes | `config.py`, `api/middleware.py`, `api/routers/`, `api/logs.py` | `test_config.py`, `test_hardening.py` |
| Database operations | Alembic migrations, schema-drift test, least-privilege roles, verified backups, restore drill | `api/db.py`, `api/migrations/`, `deploy/` | `test_migrations.py`, `deploy/rehearse.sh` |
| Cloud security | VPC, security groups, IAM least privilege, IMDSv2, KMS, SSM secrets, flow logs, no SSH | `deploy/terraform/` | Trivy IaC scan, `terraform validate` |
| Supply chain | Hash-locked wheels, digest-pinned images, SHA-pinned actions, SBOM, provenance, scan-then-sign | `Dockerfile`, `.github/workflows/` | CI, release workflow |
