# Changelog

## 2.0.0a1, Phase 1 (unreleased)

### Fixed
- **The relay could not serve from a container:** `secure-chat-api` was hard-wired to 127.0.0.1:8000. Host and port are now settings, and uvicorn trusts `X-Forwarded-For` only from configured proxies, so rate limits key on the real client IP.
- **Caddy logged the invite token** (custom headers are not redacted by default). Found by the rehearsal's leak gate; the access log now drops the header.
- Rate-limit windows were never forgotten; a client could hold unlimited WebSockets; a recipient that stopped reading could stall senders.
- Found by the full review of the **relay** and fixed, each with a regression test:
  - **One registered device could fill the disk**, because nothing limited how much it could queue. A sender can now have 200 undelivered messages and a relay 50 active devices (`SECURE_CHAT_MAX_UNDELIVERED_PER_SENDER`, `SECURE_CHAT_MAX_ACTIVE_DEVICES`). Beyond that the relay answers 507, and the client keeps the message. (ADR-006)
  - **Revoking a device with a large queue could stop the relay and leave the stolen token alive.** The whole queue was loaded into memory before the revocation was saved. The device is now cut off first; then the messages queued to and from it are purged in batches. (ADR-010)
  - **A signed-in device got a fresh rate limit from every new address.** Devices are now counted by name. Failed sign-ins are counted by address, and an address with too many is refused before the database is asked. Frames on an open WebSocket count too.
  - **A WebSocket ticket sent in a URL stayed valid** after the refusal, although the URL may have been logged. It is used up now, and the relay no longer logs such URLs. (ADR-009)
  - One damaged row in the database made its recipient's whole inbox fail with a 500. It is skipped and logged now.
  - An inbox page stops at 256 KiB now, not at 1 MiB, so that a slow connection can fetch it before the proxy's time limit. It also makes clients that never read their answer four times cheaper for the proxy.
  - The audit log on standard output reported a message or registration as accepted before the database had accepted it.
  - Refused input could appear in exception texts (`hide_input_in_errors`).
  - Production accepted `SECURE_CHAT_PURGE_INTERVAL_SECONDS=0`, which keeps undelivered messages forever.
- Found by a second independent review (code quality and design) and fixed, each with a test that fails on the old code:
  - **A ticket issued before revocation still opened a WebSocket.** The relay now checks the database when a ticket is used (operator revocations happen in another process) and forgets a device's tickets when it revokes itself.
  - **Envelope fields had no format or length checks**, and on PostgreSQL an oversized message ID crashed the request with a 500. IDs must be canonical UUIDs, device IDs are bounded, the version must be 1, keys, nonces and signatures must decode to their exact sizes, and any value the database still rejects is a 422.
  - **A wrong-length signature in a session start crashed the request with a 500**; it is a 422 now.
  - **One message the relay refused (413) blocked every later send** from that device. Permanent refusals are dropped with a clear error; a refused session start also drops its session, so the next message starts a new one. Network errors, 5xx and 429 are still retried.
  - **Acknowledging another device's message answered 403, a missing one 404**, so callers could probe which IDs exist. Both are 404 now; the attempt is still audited.
  - **A frame that was not JSON after WebSocket login crashed the handler.** It closes the socket with 1008 now.
  - **Three async handlers ran database calls on the event loop**, so one slow query stalled every request and socket on the process (an unrelated health check waited 0.51 s). The database work runs in worker threads; sending is in `api/delivery.py` and registration in `api/registration.py`.
- Found by an independent review of this phase and fixed, each with a regression test or check:
  - Malformed JSON reached FastAPI's parser before the invite gate, unaudited and without the rate limit. The register route now reads its body after the gate.
  - A hint to a socket that had just disconnected turned a successful send into a 500.
  - Production accepted an unset or match-all trusted-proxy list, which would put every client behind one rate-limit bucket.
  - Database errors could copy bound values into exception messages (`hide_parameters`).
  - The compromised-host case: backups are now write-once (`If-None-Match` is required by the instance role), and a restore runs as the schema owner instead of the superuser.
  - The smoke test's WebSocket refusal checks passed even with the Origin check removed. They now require a 403 to the upgrade itself.
  - Found by the end-to-end checks: `Retry-After` was rounded down, so a client that waited exactly as told was refused again. It is rounded up now.
  - Found by end-to-end verification: a request that failed at the proxy (a 502 while the relay restarted) went to Caddy's error log with all its headers, invite token included. Caddy's default logger now drops that header, and the rehearsal forces this case before its leak gate.
  - Database connections give up after 5 s instead of hanging for the TCP timeout (75 s on macOS, about two minutes on Linux).
  - The Postgres health check could pass during first-time initialisation; it now checks over TCP.
  - A Docker restart (a security update) would have stopped and redeployed the stack. The unit no longer depends on `docker.service` that way, and a reboot starts the last deployed release instead of pulling in undeployed changes.
  - `gw_priority` needs Docker 28, but Amazon Linux 2023 ships Docker 25; it is gone.
- Found by the full review of the **deployment** and fixed, each with a test or a rehearsal gate:
  - **Restoring a backup brought revoked devices back**, stolen tokens included. The restore now revokes them again before the relay starts. (ADR-010)
  - **A deploy could skip the backup before a migration without saying so**, when PostgreSQL was stopped or Docker returned an error. It now stops, unless the host has no database yet.
  - **The rehearsal's leak check was blind to a secret that 64 KB of logs or more followed**, so to about the first half of them. It piped the logs into `grep -q`, which stops at the first match; `pipefail` then turned "found" into "not found". It now reads a file, and fails unless it finds a line that must be there. A proper search found no secret that had slipped through.
  - The rehearsal also fails now when Caddy, the relay or PostgreSQL logged a crash. They survive most of them, so nobody would notice.
  - **A request sent one byte at a time held its connection for ever.** Caddy now ends it after 30 seconds. It also ends an answer that nobody reads after 30 seconds instead of 60, and a silent connection after 10.
  - The smoke test counted any failure as "TLS 1.2 is refused", even a lost connection. Only the server's own alert counts now.
  - The instance could read every SSM parameter in the AWS account, through an AWS-managed policy. An explicit deny leaves only its own.
  - `relay_image` accepted shell commands, and root runs the file it ends up in. Only image names pass now.
  - Caddy logged URL parameters, and a WebSocket ticket with them if a faulty client put it there.
  - The budget alert would have fired every month. The default is US$30 now, twice the expected bill.
  - Dumps were written to `/tmp`, which Amazon Linux 2023 keeps in memory. PostgreSQL and the migration had no memory limit. Unfinished uploads stayed in the bucket for ever.
- Found by the final completeness pass and fixed, each with a test or a rehearsal gate:
  - **An unexpected error was answered from outside the edge middleware:** a 500 with no request ID and none of the no-store headers, logged without the ID. The middleware now answers with a generic JSON 500 and logs the error under the same request ID.
  - **A release did not wait for CI**, so an image could be built from a commit that fails its tests. The release workflow now runs every CI job on the tagged commit first.
  - The restore drill compared only the device count. It now compares every table's row count and a digest of its rows.
  - Invite rotation had been checked by hand once. The rehearsal now rotates the token, redeploys the relay, and requires a 403 for the old token and a pass for the new one.
  - **`certifi` 2026.7.22 had a published advisory** (PYSEC-2026-4320), found by `pip-audit`; the lock file now pins 2026.10.23.
  - The secret scan failed only when it read no commits at all. It now fails unless it read every commit that `git log` lists with gitleaks' own filter; one local run had reported 6 of 43.
  - `project.license` was a TOML table, which setuptools stops accepting on 2027-02-18 (CI's editable install takes the newest setuptools). It is the SPDX string `MIT` now, and the build needs setuptools 77 or newer.
  - **`opentelemetry-api` 1.45.1, which FastAPI pulls in, had a published advisory** (CVE-2026-126360), found when every check was re-run six weeks later. The lock file now pins 1.45.3, the newest patch outside the seven-day cooldown.
  - **The image scan failed on the base image's OS packages** when it was re-run then: 37 fixable high findings (BusyBox, OpenSSL, Kerberos, musl, SQLite, zlib), and the newest official Python image still carried 34 of them. The image now applies Alpine's security fixes when it is built, on the current base (Python 3.12.16), and Caddy is pinned to 2.11.9.
- Found by the first CI runs on GitHub:
  - **Dependabot bumped CodeQL's `init` and `analyze` steps in separate pull requests**, and CodeQL refuses to run with mismatched versions. Updates to actions now arrive as one grouped pull request.
  - **A rehearsal that failed while starting the stack exited without saying why**, because the error output was discarded. It now prints Compose's own error.
  - **GitHub's Dependabot alerts flagged `setuptools` 84.0.0 in the build lock file** (GHSA-xmj3-9gf7-h52w, low: a Windows path escape). The image builds on Linux and does not ship setuptools, but CI audited only the runtime lock file, so it would not have noticed. The build lock now pins 84.2.1, and CI and `make audit` check both files.
  - **Dependabot's Python pull request failed the lock-file check over one comment line.** Dependabot edits the lock files in place and cannot update the `# via` comments, so the check now ignores comment lines; every package line and hash must still match exactly.
- Found by the full review of the **client** and fixed, each with a regression test:
  - **A message could control the reader's terminal and fake lines from other people.** Control and invisible characters are now shown as escapes, and only the sender's name stands at the left margin. Text from the relay goes through the same filter.
  - **Two commands at once lost messages**, because each wrote back the whole state file. A command now locks it until it is done.
  - **Accepting a changed key never showed the new safety number.** The warning now shows it and says what a change can mean. Only `fingerprint --accept-key-change` accepts new keys; `send` no longer does. First contact shows the number too.
  - **A conversation could not recover** after the message that started it, or more than 50 in a row, had expired. `send --new-session` starts again, and `sync` tells the reader what to ask for.
  - **A full inbox stopped `sync` at the relay's rate limit**, so a flood from one person delayed everyone else. The client now waits as long as the relay asks.
  - **Stored keys and sessions grew without a limit.** A session keeps the newest 50 keys for skipped messages, and one peer can open 50 sessions. (ADR-007)
  - **A lost connection ended in a traceback**, and a message that was kept for later was neither mentioned nor sent by `sync`.
  - **`init` failed on Windows with Python 3.11 and 3.12**, which lack `os.fchmod`. CI now runs the client on Windows.
  - **A message the terminal could not display was lost.** Messages are shown first, then saved, then acknowledged.
  - **The rehearsal failed now and then** because about 3 WebSocket requests in 1,000 were never sent. The library's threaded client uses one TLS connection from two threads, which OpenSSL forbids. The smoke test and `listen` do everything in one thread. `listen` also follows no redirects, which the library does by default.
  - The client accepted another device's keys for the name it had asked for. `repr` of the state showed the bearer token and the chain keys. Missing messages went unnoticed. A passphrase with accents could fail on another keyboard. A lost registration reply was not explained.

### Added
- **An AI reviewer for pull requests** that can only advise: one read permission, no tools for the model, a fixed form for its answer, which is escaped, and no new dependency. An evaluation measures what it finds, misses and invents on 24 changes whose answer is known. (ADR-016)
- `secure-chat-client listen` shows messages as they arrive, or within 30 seconds where a network blocks WebSockets. `send` asks for the message when none is given, which keeps it out of the shell history and the process list.
- **Production mode** (`SECURE_CHAT_ENV=production`) refuses to start with SQLite, non-HTTPS or loopback origins, no invite token, or `*` as a trusted proxy.
- **Invite-only registration** (`SECURE_CHAT_INVITE_TOKEN`, `X-Invite-Token`), checked before the body is read, with its own rate limit and an audit event for every refused invite. (ADR-013)
- **Alembic migrations** with a v2 baseline and `secure-chat-admin migrate`. A database created before migrations existed is refused rather than stamped, because its constraint names differ. Production migrates as a separate step under an owner role, and the relay uses a role without DDL. (ADR-014)
- `/readyz`, JSON logs with request IDs, audit events mirrored to the log, no-store and nosniff headers, a request-body limit, and an hourly in-process retention purge.
- Secrets can be read from files (`*_FILE`); `repr(Settings)` hides them.
- The deployment: a hardened Alpine image built from hash-pinned wheels; a Compose stack (Caddy with TLS 1.3 and hybrid post-quantum key exchange, the relay, PostgreSQL 17) with internal networks and read-only containers; host scripts for deploy, secrets, backup, restore and operator commands; systemd units; Terraform for AWS. (ADR-012)
- `scripts/smoke_test.py` (end-to-end checks against a live relay: every endpoint, with its main error responses) and `deploy/rehearse.sh` (the production stack locally, with isolation, restore and leak gates).
- CI: the tests on PostgreSQL, coverage, image and IaC scans, the rehearsal, Terraform and ShellCheck. A secret scan of every commit (gitleaks), which fails unless it read every commit git lists for it (none are read when git refuses the checkout). A complexity limit (mccabe, 10). A release workflow that scans, then signs, with SBOM and provenance. CodeQL. Dependabot with a cooldown. Every action is SHA-pinned.
- CI lints the workflows with actionlint and zizmor (images pinned by digest).
- `docs/SECURITY_REVIEW.md`: a full review of the code and the deployment on 2026-12-22, what it found, and what changed. The two planning documents of v1 (`PROJECT_SCOPE.md`, `IMPLEMENTATION_ROADMAP.md`) are gone; Git keeps them.
- `docs/DEPLOYMENT.md`, `docs/HANDS_ON_LAB.md`, ADRs 012–014, deployment sections in the threat model and claims.
- ADR-015: device tokens last until the device is revoked, and why that is safe for now.
- **Emails when the server stops, a backup fails or the stack does not start** (`alert_email`, which replaces `budget_alert_email`), and commands to test them.
- `terraform test` checks the Terraform settings without an AWS account, and CI checks the systemd units.

### Changed
- **Installing the package installs only the client.** The relay's dependencies are the `server` extra, which replaces `postgres`; `.[dev]` includes it.
- **Device names are lower case only**, so `Bob-Laptop` cannot pose as `bob-laptop`. A device with an upper-case name has to be created again.
- `migrate-state` is gone: no released version ever wrote a plaintext state file. If you still have one from v1, convert it with an earlier commit first.
- Existing encrypted state files still open. One exception: a passphrase with characters that Unicode can write in more than one way (NFKC) may no longer match; such a device has to be created again.
- **Inbox pages are bounded by size:** a page stops at about 1 MiB of encoded content (`SECURE_CHAT_INBOX_PAGE_BYTES`) but always holds one message. Before, a full page of 100 maximum-size messages was about 17 MB in one response. Sizes are read first, so messages that do not fit are never loaded.
- **The audit log is append-only** (migration 0002): a trigger refuses `UPDATE` and `DELETE` on `audit_events` for every role, and the rehearsal checks that the relay's role cannot rewrite it. Message and audit IDs are 64-bit on PostgreSQL, matching the API; they were 32-bit and would have run out at about 2.1 billion.
- **The relay is split into routers** (`api/routers/`: health, devices, messages, notifications); `create_app` only assembles the app. The database session is a FastAPI dependency, opened only for routes that use it and closed in a worker thread, and the edge middleware is pure ASGI. A test shows a slow rollback on close does not stall other requests.
- Each setting's default is written once, on `Settings`; `ENV_VARIABLES` maps the `SECURE_CHAT_*` variables to settings. Before, `from_env` repeated every default, so changing one on `Settings` would not have reached a relay configured from the environment.
- `SECURE_CHAT_ENABLE_DOCS` and `SECURE_CHAT_AUTO_MIGRATE` are gone: the environment already decides both. Development serves the API docs and migrates on startup; production does neither. Development also accepts WebSockets from `http://127.0.0.1:8000`.
- **Bundle lookups need a device token** (only members can read the key directory).
- The client refuses to send credentials over plain HTTP except to localhost, and asks for the invite token when the relay requires one.
- Constraint names follow a naming convention, so migrations can refer to them on every database.
- uvicorn is installed without the reload watcher and the `.env` and YAML loaders.
- **The image starts in production mode**, so a container that is missing its settings refuses to start. Before, it became a development relay on every interface.
- **CI installs its tools from a lock file with hashes** (`requirements/dev.txt`). Before, it took whatever PyPI offered on that day.
- **A release scans both platforms.** Trivy only looked at amd64, while the server runs arm64. The scanner now runs in a job that can neither push nor sign, and the printed `cosign verify` command accepts only the workflow and the tag that made the image, not every workflow in the repository.

## 2.0.0a0, Phase 0 (unreleased)

### Security fixes
- **Poison messages no longer block an inbox.** Each message is processed in isolation. Failures are quarantined without content and acked as `rejected` with a coarse reason. Every inbox page is read, and messages from a peer whose key changed are held until verified. (ADR-007)
- **The client state file is encrypted at rest** with AES-256-GCM under an Argon2id key (t=3, 64 MiB, p=4). The header is authenticated and the KDF parameters are bounded. `migrate-state` encrypts v1 files. (ADR-008)
- **WebSocket tickets are no longer accepted in URLs.** They must be sent in the first frame within a timeout. (ADR-009)
- **The relay purges ciphertext on delivery.** A TTL purge job handles undelivered messages, and idempotency now uses an envelope digest. (ADR-006)
- **Device revocation works.** It is available self-service and to operators, returns 410 for peers, purges queued ciphertext, reserves the device ID, and the client refuses revoked peers. (ADR-010)
- **De-duplication no longer trusts relay-assigned IDs.** It uses `(sender, client_message_id)`, which is bound into the AEAD associated data. A new session is stored only after its first message verifies.
- `cryptography` upgraded to ≥ 50.0.2, fixing PYSEC-2026-3552/3553/3554 and GHSA-537c-gmf6-5ccf.

### Added
- `secure-chat-admin` with `purge` and `revoke-device`.
- Client commands `quarantine`, `revoke --yes` and `migrate-state`.
- Settings `SECURE_CHAT_WS_AUTH_TIMEOUT`, `SECURE_CHAT_UNDELIVERED_TTL_DAYS` and `SECURE_CHAT_TOMBSTONE_TTL_DAYS`.
- An in-process harness that runs the real CLI code against the real relay (`tests/conftest.py`).
- ADR-011, lessons from the M.Tech anonymous-credential scheme.

### Changed
- Bundle lookups and sends for revoked devices return 410 instead of 404.
- Ack accepts an optional `{"disposition", "reason"}` body.
- The demo decrypts the envelope returned by the relay.

### Breaking
- The relay database schema changed. The v2 relay refuses a v1 database until it is recreated.
- Client state files must be encrypted (`migrate-state`), and the CLI needs a passphrase.

## 0.1.0 (August 2026)
- Secure Chat Foundation: FastAPI ciphertext relay, educational E2EE client, TLS 1.3/mTLS lab, threat model and ADRs 001–005.
