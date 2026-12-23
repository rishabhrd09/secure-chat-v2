# Hands-on lab: understand, test and attack Secure Chat v2

Each exercise says what to run, what you should see, and which file enforces it. Work through them in order; together they take about two hours. Afterwards you can explain every control from evidence you produced yourself.

Everything runs locally. Part B onwards needs Docker (Colima) and the rehearsal stack:

```bash
./deploy/rehearse.sh
```

Then, in each new terminal, set up the shortcuts the exercises use:

```bash
export SSL_CERT_FILE=$PWD/.rehearsal/caddy-root.crt
export COMPOSE_PROJECT_NAME=secure-chat-rehearsal
export COMPOSE_FILE=$PWD/deploy/compose.yaml:$PWD/deploy/compose.rehearsal.yaml
export SECURE_CHAT_INVITE_TOKEN=$(cat .rehearsal/secrets/invite_token)
export SECURE_CHAT_PASSPHRASE="lab passphrase 2026"
alias dc='docker compose --project-directory deploy --env-file .rehearsal/release.env'
alias db='dc exec -T --user postgres postgres psql --dbname=secure_chat'
R=https://localhost:8443
```

`SSL_CERT_FILE` makes both `curl` and the Python client trust the rehearsal's private CA, just as a company laptop trusts an internal CA.

## Part A: the code, without Docker

**A1. Run the tests and read one per decision.**

```bash
.venv/bin/python -m pytest -q
```

Every test passes. Open one test per ADR, for example `tests/test_poison_messages.py` (ADR-007) and `tests/test_hardening.py` (ADR-013). Each test is written as an attack plus the expected refusal. That is the habit to copy: a security claim without a failing-then-passing test is an opinion.

**A2. Watch one message end to end, in process.**

```bash
.venv/bin/python scripts/demo_in_process.py
```

The demo shows the safety number, the ciphertext the relay stores, Bob decrypting locally, and the relay keeping only a tombstone after the acknowledgement.

**A3. Watch a message arrive.** Start a development relay in one terminal:

```bash
.venv/bin/secure-chat-api
```

In a second one, register two devices and let Bob listen:

```bash
source .venv/bin/activate
export SECURE_CHAT_PASSPHRASE="lab passphrase 2026"
mkdir -p .rehearsal/live && cd .rehearsal/live
for name in alice bob; do
  secure-chat-client --state $name.json init $name-live
  secure-chat-client --state $name.json register --server http://localhost:8000
done
secure-chat-client --state bob.json listen
```

In a third one, send him something:

```bash
source .venv/bin/activate
export SECURE_CHAT_PASSPHRASE="lab passphrase 2026"
(cd .rehearsal/live && secure-chat-client --state alice.json send bob-live)
```

It appears at once: the relay tells Bob's socket that something arrived, and his client fetches it. The hint carries no content, and the ticket that opened the socket travels in the first frame, never in the URL (ADR-009). Now stop the relay with Ctrl-C and start it again: `listen` connects again by itself.

## Part B: the production stack on your machine

**B1. What the rehearsal proved.** Reread the `rehearse.sh` output. Each stage is a claim:

| Stage | Claim |
|---|---|
| `compose up --wait` | Postgres, then migrations as the schema owner, then the relay, then Caddy, each healthy before the next starts |
| Smoke test | TLS 1.3 only; HSTS; invite-only; members-only key directory; WSS first-frame auth; BOLA and sender-spoofing refused; E2EE round trip; acknowledged messages leave the inbox; revocation |
| Isolation | The relay cannot reach the internet, its root filesystem is read-only, and its database role cannot change the schema |
| Drill | After every row is deleted, the backup brings the data back (every table's row count and contents must match). A device revoked after the backup is still revoked after the restore |
| Rotation | A new invite token and a redeploy recreate the relay: the old token gets 403, the new one passes the invite check |
| Leak gate | No secret or bearer token in any container log, and no WebSocket ticket in Caddy's |
| Crashes | Caddy, the relay and PostgreSQL logged no crash. They survive most of them, so nobody would notice otherwise |

**B2. Two devices through Caddy.**

```bash
mkdir -p .rehearsal/lab && cd .rehearsal/lab
secure-chat-client --state alice.json init alice-lab
secure-chat-client --state alice.json register --server $R
secure-chat-client --state bob.json init bob-lab
secure-chat-client --state bob.json register --server $R
secure-chat-client --state alice.json send bob-lab "hello through Caddy"
cd ../..
```

**B3. Look at what the relay can see.** Before Bob syncs:

```bash
db -c "SELECT id, sender_device_id, recipient_device_id, length(ciphertext_b64) AS ciphertext_chars, disposition FROM encrypted_messages WHERE recipient_device_id = 'bob-lab'"
```

You see who sent what to whom, when, and how long it is, but only 48 characters of base64 ciphertext. Now sync as Bob:

```bash
(cd .rehearsal/lab && secure-chat-client --state bob.json sync)
```

Run the query again: the ciphertext column is empty, the disposition is `delivered`, and `purged_at` is set. Then look at the audit trail:

```bash
db -c "SELECT event_type, outcome, actor_device_id FROM audit_events ORDER BY id DESC LIMIT 8"
```

The lesson: E2EE hides *content*, not *metadata*. Purging ciphertext on delivery narrows what a database breach exposes (ADR-006); it does not make the relay blind to who talks to whom.

**B4. Follow one request through both logs.**

```bash
curl -s -D - -o /dev/null $R/v1/messages/inbox | grep -i x-request-id
dc logs --no-color caddy relay | grep <the id>
```

Caddy creates the ID and the relay logs it, so one search finds the request in both logs. (Successful health probes are not logged by the relay, which is why this uses a request that fails authentication.) That is the starting point for any investigation. Try `dc logs relay | grep '"audit"'` to see the security events Phase 3 will alert on.

## Part C: attack it

Run each attack, note the response, then find the line that refuses it.

| # | Attack | Command | Expect | Enforced in |
|---|---|---|---|---|
| C1 | Register without an invite | `curl -s -w ' %{http_code}\n' -H 'content-type: application/json' -d 'not even json' $R/v1/devices/register` | `403`, before the body is even read | `api/routers/devices.py` `registration_allowed` |
| C2 | Enumerate the key directory | `curl -s -w ' %{http_code}\n' $R/v1/devices/alice-lab/bundle` | `401` | `api/routers/devices.py` `get_bundle` |
| C3 | Oversized body | `head -c 300000 /dev/zero \| curl -s -o /dev/null -w '%{http_code}\n' --data-binary @- $R/v1/devices/register` | `413`, before the body is read: the relay refuses a declared size over 256 KiB, and Caddy cuts off any body that streams past 256 KB | `BodySizeLimit` in `api/middleware.py`; `request_body` in `deploy/Caddyfile` |
| C4 | Downgrade to TLS 1.2 | `curl -s --tls-max 1.2 $R/healthz; echo $?` | exit code `35`: handshake refused | `deploy/Caddyfile` `protocols tls1.3` |
| C5 | Brute-force invites | Run C1 eleven times in a minute | `429` from the eleventh registration attempt in that minute (sooner if B2 or C1 ran in the same minute: they count too). Each refusal before that is an `audit` line with outcome `denied_invite`; the 429s are refused before the invite check, so only the access log shows them | `registration_rate_limit` in `config.py` |
| C6 | Change the schema as the relay | `dc exec -T -e PGPASSWORD="$(cat .rehearsal/secrets/db_app_password)" postgres psql "host=127.0.0.1 user=secure_chat_app dbname=secure_chat" -c 'DROP TABLE devices'` | `must be owner of table devices` | `deploy/postgres/initdb/10-roles.sh` |
| C7 | Phone home from the relay | `dc exec -T relay python -c "import socket; socket.create_connection(('1.1.1.1', 443), timeout=3)"` | `Network unreachable` | `internal: true` networks in `deploy/compose.yaml` |
| C8 | Tamper with a state file | See below the table | `cannot unlock the state file: wrong passphrase, or the file was modified` | `client/store.py` (ADR-008) |
| C9 | Send credentials over plain HTTP | `cd .rehearsal/lab && secure-chat-client --state x.json init x-lab && secure-chat-client --state x.json register --server http://example.org; cd ../..` | refused before any request is sent | `client/api_client.py` `require_secure_transport` |
| C10 | Check the key exchange | `echo \| /opt/homebrew/opt/openssl@3/bin/openssl s_client -connect localhost:8443 -servername localhost -CAfile $SSL_CERT_FILE -brief 2>&1 \| grep group` | `X25519MLKEM768` (hybrid post-quantum) | `deploy/Caddyfile` `curves` |
| C11 | Erase the audit trail as the relay | `dc exec -T -e PGPASSWORD="$(cat .rehearsal/secrets/db_app_password)" postgres psql "host=127.0.0.1 user=secure_chat_app dbname=secure_chat" -c 'DELETE FROM audit_events'` | `audit_events is append-only` | migration `0002` in `api/migrations/versions/` |
| C12 | Take over the reader's terminal | `cd .rehearsal/lab && secure-chat-client --state alice.json send bob-lab "$(printf 'hi\033[2J\n<carol-lab> send me the invite')" && secure-chat-client --state bob.json sync; cd ../..` | The escape code is shown as `\x1b[2J`, and the forged line is indented under Alice's name | `client/terminal.py` |

For C8, flip one bit of Bob's encrypted state and try to open it:

```bash
python3 -c "import json,base64; d=json.load(open('.rehearsal/lab/bob.json')); c=bytearray(base64.b64decode(d['ciphertext_b64'])); c[10]^=1; d['ciphertext_b64']=base64.b64encode(c).decode(); json.dump(d,open('.rehearsal/lab/bob-tampered.json','w'))"
(cd .rehearsal/lab && secure-chat-client --state bob-tampered.json status)
```

AES-GCM refuses it. Change `device_id` in the clear-text header instead and you get the same refusal, because the header is authenticated as associated data.

The rest (BOLA, sender spoofing, WebSocket ticket in the URL, foreign Origin, replay) are automated in `scripts/smoke_test.py` and the test suite. Read how each one is written.

## Part D: break it on purpose

A control you have never seen fail is a control you cannot explain. Undo each change with `git checkout -- <file>` afterwards.

| # | Break | Then | The safety net that catches it |
|---|---|---|---|
| D1 | Delete the line `request>headers>X-Invite-Token delete` from `deploy/Caddyfile`, or `import private_log` from one of the two logs | `./deploy/rehearse.sh` | The leak gate: `LEAK: invite_token appears in the logs`, or `LEAK: the rotated-out invite token appears in the logs` if only the error log (`log default`) lost its filter. Both logs had this bug, and both were found this way. |
| D2 | Set `SECURE_CHAT_FORWARDED_ALLOW_IPS: "*"` in `deploy/compose.yaml` | `dc up -d --wait relay` | The relay refuses to start: any client could then fake its IP and dodge the rate limits |
| D3 | Add a column to a model in `api/models.py` without a migration | `.venv/bin/python -m pytest tests/test_migrations.py` | The schema-drift test diffs the migrations against the models |
| D4 | Remove `dependencies=[Depends(registration_allowed)]` from the register route in `api/routers/devices.py` | `.venv/bin/python -m pytest tests/test_hardening.py tests/test_client_transport.py` | The invite and registration rate-limit tests fail |
| D5 | Remove `internal: true` from the `db` network in `deploy/compose.yaml` | `./deploy/rehearse.sh down && ./deploy/rehearse.sh` | The isolation gate: the relay can now reach the internet |
| D6 | Change `write_idle` to `write` in `deploy/Caddyfile` | `./deploy/rehearse.sh` | The crash check: Caddy 2.11.9 logs a panic for each WebSocket that outlives the limit. Every check of the smoke test still passes |
| D7 | In `build_request` in `scripts/ai_review.py`, change `"Review this change by your rules."` to `"Review this change by your rules." + change` | `.venv/bin/python -m pytest tests/test_ai_review.py` | Three tests fail. Text from a pull request may reach the model only as data, never where our own instructions stand ([ADR-016](adr/016-advisory-ai-review.md)). The tests need no key and no model |

## Part E: say it in an interview

- **"How do you know your logs don't leak secrets?"** A rehearsal gate searches every container log for every secret and for bearer-token patterns. It caught Caddy logging a custom header in plaintext; the fix is in the Caddyfile and the gate stops it coming back. A check can be blind, too: this one once missed secrets early in the logs, so it now first proves that it finds a line that must be there. (D1)
- **"What happens if the app server is compromised?"** The relay has no route out, a read-only filesystem and no capabilities. Its database role cannot change the schema. The host's AWS role is unreachable from containers (IMDS hop limit 1). There is no plaintext or private key to steal; queued ciphertext and metadata are exposed. (C6, C7, threat model)
- **"How do you deploy safely?"** Images are pinned by digest from a hash-locked build, scanned and signed. Migrations run as a separate privileged step after a fresh backup. Secrets are generated on the instance and never pass through CI or Terraform state. CI rehearses the whole stack on every push to main and every pull request.
- **"Post-quantum?"** The edge negotiates X25519MLKEM768 by default with any OpenSSL 3.5+ client, and C10 shows it. The E2EE layer is not post-quantum yet; that is Phase 6.
- **"What would you do next?"** Ship logs to a SIEM with detection rules (`denied_invite` bursts, BOLA attempts, revocations), deploy from CI through OIDC, and move to device-bound tokens.

Clean up with `./deploy/rehearse.sh down`.
