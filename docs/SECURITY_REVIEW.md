# Security review, December 2026

A review of the whole project: what was checked, what was wrong, what changed, and what remains.

It was an internal review with the help of an AI assistant, not an independent audit. The [limits of the project](SECURITY_CLAIMS_AND_LIMITATIONS.md) still apply: the encryption protocol is educational.

## Result

- **The design held.** The review found no way for a network attacker, a database thief or another registered user to read a message, to change one unnoticed, or to act as somebody else's device.
- **One finding was serious (R1).** Enough queued messages crashed the relay whenever somebody tried to revoke a device, so a stolen token stayed alive.
- **Most others appeared only when something went wrong:** a full inbox, a lost connection, an expired message, two commands at once, a restore. The normal paths were well tested, and these were not.

| Severity | Found | Fixed | Documented | Accepted | Open |
|---|---|---|---|---|---|
| High | 1 | 1 | 0 | 0 | 0 |
| Medium | 12 | 12 | 0 | 0 | 0 |
| Low to medium | 16 | 14 | 1 | 1 | 0 |
| Low | 22 | 16 | 1 | 4 | 1 |
| Notes | 3 | 1 | 0 | 2 | 0 |
| **Total** | **54** | **44** | **2** | **7** | **1** |

## Scope and method

Reviewed on 22 December 2026 at commit `f38c1ec`: all 140 files of the repository, which means the relay, the client, the cryptography, the TLS lab, the tests, the container image, the deployment (Compose, Caddy, scripts, Terraform), the workflows and the documents.

1. **Baseline.** Every CI check and the production rehearsal ran first. All were green.
2. **Reading.** Every file, line by line. Every line that no test ran was tested, removed or justified.
3. **Attacks.** Each finding was reproduced with a test or against the running stack before it counted, except where the table says "read" or "calculated".
4. **Fixes.** Each one has a test or a rehearsal step, unless only a release or an AWS account could show it. Those fixes were then undone once, to see the check fail.
5. **Everything again.** All checks, the rehearsal and the attacks ran on the fixed version.

Not covered: a live deployment on AWS, because there is none yet, and the inner workings of the libraries used. What only AWS can enforce has commands in the [runbook](DEPLOYMENT.md#check-the-aws-permissions-once) for after the first deploy.

## What was attacked and held

| Attack | Result |
|---|---|
| Read, acknowledge or send as another device | Refused; another device's message looks like a missing one (404) |
| Change ciphertext, sender, recipient, session or number | Decryption fails with one generic error, and the session does not move |
| Replay a delivered message, also as a malicious relay | Never shown twice |
| Weaker transport | TLS 1.2 is refused. Plain HTTP is redirected, and the client never sends credentials over it, except to localhost |
| Request smuggling and malformed HTTP (16 variants) | Refused, or treated as separate requests that Caddy logs |
| A forged `X-Forwarded-For` to escape a rate limit | Ignored |
| A WebSocket from a foreign website | 403 before the socket opens |
| Reaching the internet or the cloud's metadata address from the relay's container | No route |
| Dropping tables or rewriting the audit log with the relay's database account | Permission denied |

## Findings

R is the relay, F the client and its cryptography, D the deployment, S the build. In the category column, API1 to API10 are the [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/) and A01 to A10 the OWASP Top 10 (2025).

### High

| | Finding | What changed | Category | Checked by |
|---|---|---|---|---|
| R1 | Revoking a device loaded its whole queue into memory. One sender could fill a queue in about 25 minutes (calculated) that crashed the relay at every attempt, so a stolen token kept working. | The revocation is saved first. The queue is purged afterwards, in batches that never load a message. | API4, CWE-770 | `test_revocation.py`, `test_retention.py` |

### Medium

| | Finding | What changed | Category | Checked by |
|---|---|---|---|---|
| D10 | Restoring a backup brought revoked devices back. | The restore revokes them again before the relay starts. | API2, CWE-613 | Rehearsal |
| D7 | A deploy went on without a backup when PostgreSQL was stopped or Docker failed. | It stops. Only a host without a database goes on. | A10, CWE-391 | `test_deploy_scripts.py` |
| F1 | Escape codes in a message could clear the reader's screen or fake a line from somebody else. | Control characters are shown, not obeyed, and continued lines are indented. | A05, CWE-150 | `test_terminal.py` |
| F2 | A sender could make the recipient store keys and sessions without end. | At most 50 skipped keys per session and 50 sessions per person. | A06, CWE-770 | `test_crypto.py`, `test_client_flow.py` |
| F3 | If the first message of a conversation expired, nothing after it could be read, and no command started afresh. | `send --new-session`, and `sync` says what to ask for. | A10, CWE-755 | `test_client_flow.py` |
| F4 | Two commands at the same time undid each other's changes and lost messages. | The state file is locked while a command runs. | A06, CWE-362 | `test_client_commands.py` |
| F5 | On Windows with Python 3.11 or 3.12 the client could not create its state file. | The call that Windows lacks is gone, and CI runs the client on Windows. | Compatibility | `test_state_encryption.py`, CI |
| F6 | A lost connection ended in a Python error, or in silence. | The client says that the message is saved, and the next `sync` sends it. | A10, CWE-755 | `test_client_flow.py` |
| F7 | A full inbox used up the rate limit, so `sync` stopped halfway. One person could delay everybody's messages. | The client waits as long as the relay asks, then goes on. | API4, CWE-755 | `test_client_flow.py` |
| F8 | Accepting somebody's changed key never showed the new safety number. | Only the command that shows the number can accept the key. | A06, CWE-357 | `test_client_flow.py` |
| R2 | One device could store 30 GB a day on a 20 GB disk (calculated). | At most 200 undelivered messages per sender and 50 active devices. | API4, CWE-770 | `test_limits.py` |
| S1 | The release scan looked at the amd64 image, and the server runs arm64. | Both are scanned before anything is signed. | A03, CWE-1395 | `release.yml`; first runs at the first release |

### Low to medium

| | Finding | What changed | Category | Checked by |
|---|---|---|---|---|
| D1 | A request sent one byte at a time held its connection for ever. | Requests end after 30 seconds. | API4, CWE-400 | Smoke test |
| D4 | Terraform accepted an image name that contained a shell command, and root ran it. The owner would have had to paste it. | Only the characters of image names pass. | A05, CWE-78 | `terraform test` |
| D5 | The budget alert would have fired every month. | The default is twice the expected bill. | A09 | Read |
| D6 | The server could read every secret in the account's parameter store (read, not tested). | An explicit deny leaves only its own. | A01, CWE-272 | `terraform test`; runbook |
| D8 | Nobody was told when a backup failed or the server stopped. | Emails for both. | A09 | `test_deploy_scripts.py`, `terraform test` |
| D11 | 2,000 half-sent requests from one client use up Caddy's memory. It restarts within about a second. | **Accepted**, see below. | API4, CWE-770 | Measured |
| D12 | The rehearsal's leak check was blind to a secret that 64 KB of logs or more followed, so to about the first half of them. None had slipped through. | It searches a file, and first proves that it finds a line that must be there. | A10, CWE-253 | Rehearsal |
| F9 | The client did not notice when the relay answered with another device's keys. | It refuses them. | API10, CWE-345 | `test_client_flow.py` |
| F19 | A message that the terminal could not display was lost. | It is shown with escapes, and counts as read only after it was shown. | A10, CWE-176 | `test_terminal.py` |
| R3b | Each new address gave a device a fresh rate limit. | Signed-in devices are counted by name. | API4, CWE-799 | `test_limits.py` |
| R4 | Nothing trims the audit log, and no document said so. | **Documented** in the threat model and [ADR-014](adr/014-migrations-and-least-privilege-database-roles.md). | A09 | — |
| R8 | A WebSocket ticket sent in the URL was refused, but logged and still valid. | It is used up, and no log keeps it. | A09, CWE-532 | `test_websocket.py`, rehearsal |
| R10 | The image started in development mode unless told otherwise. | Production is its default, so without settings it refuses to start. | API8, CWE-1188 | CI |
| R16 | A signed-in WebSocket could send any number of frames and slow everybody down. | Frames count against the rate limit. | API4, CWE-799 | `test_limits.py` |
| S2 | The suggested signature check accepted any workflow in the repository. | It names the exact workflow and tag. | A08, CWE-347 | Read; first used at the first release |
| S4 | CI installed its own tools without pinned hashes. | A lock file for them. | A03, CWE-1357 | CI |

### Low

| | Finding | What changed | Category | Checked by |
|---|---|---|---|---|
| D9 | No memory limit for PostgreSQL; unfinished uploads were kept; the S3 endpoint has no policy. | Limits and a clean-up rule. The endpoint policy is **accepted**, with the reason in `network.tf`. | API4, CWE-770 | `docker inspect`; read |
| D13 | The smoke test took any error for "TLS 1.2 is refused", even a lost connection. | Only the server's own alert counts. | CWE-253 | Smoke test |
| D14 | The smoke test's WebSocket library used one TLS connection from two threads. About 3 in 1,000 connections lost their request, and Python itself could crash. | One thread does all the work: none of 10,800 was lost. | CWE-362 | Measured; `test_listen.py` |
| F10 | Debug output of the client's state showed its secrets. | They are left out. | CWE-532 | `test_state_encryption.py` |
| F11 | Message text appeared in the process list and the shell history. | `send` asks for the text when none is given. | CWE-214 | `test_client_commands.py` |
| F12 | A lost answer to a registration uses up the device name. | The error explains it. Handing out a second token would be worse. | CWE-755 | `test_client_flow.py` |
| F13 | First contact did not mention the safety number. | It is shown once. | CWE-357 | `test_client_flow.py` |
| F15 | A power cut right after a save can undo that save. | **Accepted.** The old file stays intact, and the relay refuses a reused message number. | Reliability | Read |
| F16 | The session key does not include the recipient's public key. | **Accepted for now.** No attack is known: both names are signed, and every message authenticates them. The post-quantum handshake replaces this step. | A04 | Read |
| F17 | The same passphrase typed on another keyboard could fail to open the file. | It is normalised first. | CWE-176 | `test_state_encryption.py` |
| F20 | Missing messages were never reported. | `sync` counts them. | CWE-223 | `test_client_flow.py` |
| R3 | Failed sign-ins had no limit. | 120 a minute per address. | API2, CWE-307 | `test_limits.py` |
| R5 | The log reported success before the database had accepted a message. | It is written afterwards. | A09 | `test_api.py` |
| R6 | `bob-laptop` and `Bob-Laptop` were two devices. | Lower case only. | CWE-1007 | `test_client_commands.py`, `test_client_flow.py` |
| R7 | Message numbers show members how busy the relay is. | **Accepted.** Members see them for their own messages only. | CWE-200 | Tested |
| R9 | Production could be started with API docs on, or with the purge off. | The settings are gone, and a relay without the purge refuses to start. | API8 | `test_config.py` |
| R11 | One damaged database row blocked an inbox, and its content went to the log. | The row is skipped, and errors quote no values. | A10, CWE-532 | `test_api.py` |
| R12 | A comment claimed that every refusal is audited. | **Documented.** Refused sign-ins stay out on purpose: strangers could fill the database. | A09, CWE-778 | — |
| R13 | After an operator's revocation an open socket stays open. | **Accepted.** It receives nothing and cannot reconnect ([ADR-010](adr/010-device-revocation.md)). | CWE-613 | Tested |
| R17 | A message sent during a revocation stayed for 30 days. | The hourly purge removes it. | CWE-367 | `test_retention.py` |
| S3 | The release workflow had a permission it did not need. | Removed. | A03, CWE-272 | First runs at the first release |
| S6 | Release tags are not protected, and pinned actions are a habit, not a rule. | **Open:** repository settings, for the owner. | A08 | GitHub API |

### Notes

- **F14, accepted:** the client accepts upper-case message IDs. The relay refuses them, and the exact text is authenticated.
- **F18, fixed:** nothing used the relay's WebSocket except the tests. `secure-chat-client listen` does now.
- **S5, accepted:** CodeQL had four open alerts. One led to a change: the smoke test could have used TLS 1.2 where nothing needed it, and now it cannot. The other three are false positives. The TLS lab does set TLS 1.3 as its minimum, and the log line that CodeQL doubts is JSON, which escapes line breaks.

### Mistakes in the fixes

Checking the fixes showed two mistakes in them. Neither reached `main`:

- **The first time limit against slow clients (D1) made Caddy crash** whenever a WebSocket outlived it, because of a bug in Caddy 2.11.9. Caddy survives such a crash, so all 64 checks passed. Only its log showed it. Another setting does the same job without the bug, and the rehearsal now fails when a crash is in the logs.
- **`listen` followed redirects**, so a relay could have sent its users to any other address. It follows none now, and a test proves it.

## Why some risks are accepted

- **One client can use up the server's memory for connections (D11).** Caddy cannot limit connections per address. 1,000 half-sent requests did no harm; 2,000 (471 MB) did. No message is lost, but whoever repeats it keeps the relay from answering. A firewall rule on the host or a load balancer in front would prevent it. The first needs the real host to test, and the second costs several times the whole stack.
- **One host, no failover.** Rebuilding it from a backup takes about 30 minutes (estimated), and up to a day of undelivered messages can be lost.
- **Two devices that work together** can still write about 160 MB of records a day. **One invite holder** can take all 50 places until the operator revokes them. Both need accounts to solve properly.
- **The protocol** has no forward secrecy for the recipient, no recovery within a session after a compromise, and no post-quantum protection of the messages themselves ([ADR-003](adr/003-educational-protocol-not-production-signal.md)).

## Repeat it

```bash
python -m pip install -e ".[dev]"
pytest -v                     # the names of the tests say what they prove
make test-postgres            # the same on PostgreSQL
./deploy/rehearse.sh          # the production stack: attacks, isolation, restore, rotation, logs
```

The [hands-on lab](HANDS_ON_LAB.md) has the attacks one by one, and shows how to break the defences on purpose.
