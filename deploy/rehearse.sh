#!/usr/bin/env bash
# Rehearse the production deployment on this machine (Docker or Colima):
# build the image, generate throwaway secrets, start the production stack with
# Caddy's local CA, run the smoke test, then the isolation checks, a
# backup-and-restore drill (a revoked device must stay revoked), an
# invite-token rotation, and a search of all logs for secrets and crashes.
#
#   deploy/rehearse.sh          everything above
#   deploy/rehearse.sh down     stop the rehearsal and delete its data
#
# Afterwards the relay answers at https://localhost:8443 (trust the CA in
# .rehearsal/caddy-root.crt with SSL_CERT_FILE). Nothing here touches AWS.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
work=${REHEARSAL_DIR:-$repo/.rehearsal}

export COMPOSE_PROJECT_NAME=secure-chat-rehearsal
export COMPOSE_FILE="$here/compose.yaml:$here/compose.rehearsal.yaml"
export STACK_DIR=$here
export ENV_FILE=$work/release.env
CADDYFILE_SHA256=$(shasum -a 256 "$here/Caddyfile" | cut -d ' ' -f 1)
export CADDYFILE_SHA256

compose() {
  docker compose --project-directory "$STACK_DIR" --env-file "$ENV_FILE" "$@"
}

# `up` is quiet when it works, but on failure it shows Compose's own error (an image
# that cannot be pulled, a container that never becomes healthy) instead of exiting
# silently.
compose_up() {
  if ! compose up --detach --wait "$@" >"$work/compose-up.log" 2>&1; then
    cat "$work/compose-up.log" >&2
    return 1
  fi
}

# As in bin/secure-chat-deploy: the relay reads its secrets at start, so their hash
# is a container label, and a rotated secret makes `up` recreate the relay.
secrets_sha256() {
  cat "$work/secrets/invite_token" "$work/secrets/db_app_password" | shasum -a 256 | cut -d ' ' -f 1
}

# One line per table: name, row count and a digest of every row, so the restore
# drill notices a table that comes back empty, short or altered.
table_fingerprints() {
  compose exec -T --user postgres postgres \
    psql --dbname=secure_chat --tuples-only --no-align --quiet <<'SQL'
SELECT format(
  'SELECT %L, count(*), md5(coalesce(string_agg(t::text, %L ORDER BY t::text), %L)) FROM public.%I t',
  tablename, E'\n', '', tablename)
FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename
\gexec
SQL
}

# The status of a request through Caddy that carries this secret header. The header goes
# in a file, never on a command line.
status_with() {
  local header=$1 status
  shift
  (umask 077 && printf '%s\n' "$header" >"$work/secret.header")
  status=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$work/caddy-root.crt" \
    -H @"$work/secret.header" "$@")
  rm -f "$work/secret.header"
  printf '%s' "$status"
}

# An empty registration with this invite token: 403 means the token was refused, 422 that
# it passed and only the body failed.
registration_status() {
  status_with "X-Invite-Token: $1" -H 'content-type: application/json' -d '{}' \
    https://localhost:8443/v1/devices/register
}

# 200 while the device with this token is active, 401 once it is revoked.
inbox_status() {
  status_with "Authorization: Bearer $1" https://localhost:8443/v1/messages/inbox
}

# Register a device from inside the relay container, and print its token (captured below,
# never shown).
register_device() {
  compose exec -T relay python - "$1" <<'PY'
import sys
from pathlib import Path

import httpx

from secure_chat_foundation.crypto.identity import IdentityKeyPair

answer = httpx.post(
    "http://127.0.0.1:8000/v1/devices/register",
    json=IdentityKeyPair.generate(sys.argv[1]).public_bundle().as_dict(),
    headers={"X-Invite-Token": Path("/run/secrets/invite_token").read_text().strip()},
)
print(answer.raise_for_status().json()["bearer_token"])
PY
}

# Whether this text is anywhere in the containers' logs. This reads a file on purpose: in
# `printf ... | grep -q`, grep stops at the first match. If 64 KB or more follow, printf
# then fails, and pipefail turns "found" into "not found".
logged() {
  grep -qF -- "$1" "$work/containers.log"
}

# Fail unless the status is the expected one.
expect() {
  local what=$1 status=$2 expected=$3
  if [ "$status" != "$expected" ]; then
    echo "FAIL: $what got $status, not $expected" >&2
    return 1
  fi
}

main() {
  if [ "${1:-}" = "down" ]; then
    if [ -f "$ENV_FILE" ]; then
      compose --profile smoke down --volumes --remove-orphans
    fi
    rm -rf "$work"
    return 0
  fi

  mkdir -p "$work/secrets"
  chmod 0700 "$work" "$work/secrets"
  cat >"$ENV_FILE" <<EOF
RELAY_IMAGE=secure-chat-relay:rehearsal
SECURE_CHAT_DOMAIN=chat.rehearsal.test
SECRETS_DIR=$work/secrets
BACKUP_URI=file://$work/backups
REHEARSAL_CA_FILE=$work/caddy-root.crt
EOF

  echo "==> building the relay image"
  docker build --quiet --tag secure-chat-relay:rehearsal "$repo" >/dev/null

  echo "==> generating throwaway secrets in $work/secrets"
  local name
  for name in postgres_superuser_password db_owner_password db_app_password invite_token; do
    if [ ! -s "$work/secrets/$name" ]; then
      openssl rand -hex 32 | tr -d '\n' >"$work/secrets/$name"
      chmod 0644 "$work/secrets/$name"
    fi
  done
  SECRETS_SHA256=$(secrets_sha256)
  export SECRETS_SHA256

  echo "==> starting the production stack (Caddy with its local CA)"
  compose_up --quiet-pull
  compose ps --format 'table {{.Service}}\t{{.Status}}'
  compose cp caddy:/data/caddy/pki/authorities/local/root.crt "$work/caddy-root.crt" 2>/dev/null
  chmod 0644 "$work/caddy-root.crt"

  echo "==> smoke test through Caddy (TLS, WSS, invite-only, E2EE round trip)"
  compose run --rm smoke

  echo "==> isolation and least privilege"
  if compose exec -T relay python -c \
    "import socket; socket.create_connection(('1.1.1.1', 443), timeout=3)" 2>/dev/null; then
    echo "FAIL: the relay container can reach the internet" >&2
    return 1
  fi
  echo "the relay container has no route to the internet"
  if compose exec -T relay sh -c "touch /opt/venv/probe" 2>/dev/null; then
    echo "FAIL: the relay's root filesystem is writable" >&2
    return 1
  fi
  echo "the relay's root filesystem is read-only (uid $(compose exec -T relay id -u))"
  local sql
  # The smoke test has written audit rows by now, so the last two reach the trigger.
  for sql in "CREATE TABLE intruder (i int)" "DROP TABLE audit_events" "TRUNCATE devices" \
    "UPDATE audit_events SET outcome = 'forged'" "DELETE FROM audit_events"; do
    if compose exec -T -e PGPASSWORD="$(cat "$work/secrets/db_app_password")" postgres \
      psql "host=127.0.0.1 user=secure_chat_app dbname=secure_chat" --command="$sql" \
      >/dev/null 2>&1; then
      echo "FAIL: the relay's database role could run: $sql" >&2
      return 1
    fi
  done
  echo "the relay's database role cannot create, drop or truncate tables, or rewrite the audit log"

  echo "==> backup and restore drill"
  local laptop stolen
  laptop=drill-$(date +%s) # new on every run, because the relay never gives out a name twice
  stolen=$(register_device "$laptop")
  "$here/bin/secure-chat-backup"
  local before after
  before=$(table_fingerprints)
  compose exec -T --user postgres postgres \
    psql --dbname=secure_chat --quiet --command="TRUNCATE audit_events, encrypted_messages, devices"
  "$here/bin/secure-chat-restore"
  after=$(table_fingerprints)
  if [ -z "$before" ] || [ "$before" != "$after" ]; then
    echo "restore drill FAILED: the tables differ from the backup (table|rows|digest)" >&2
    diff <(printf '%s\n' "$before") <(printf '%s\n' "$after") >&2 || true
    return 1
  fi
  echo "restore drill passed: after deleting every row, each table matches the backup"
  printf '%s\n' "$after" | awk -F '|' '{ printf "  %-18s %s rows\n", $1, $2 }'

  # The backup is from before the laptop was stolen, so it says that the device is fine.
  expect "the stolen device's token" "$(inbox_status "$stolen")" 200
  "$here/bin/secure-chat-admin" revoke-device "$laptop" --reason lost
  expect "the revoked token" "$(inbox_status "$stolen")" 401
  "$here/bin/secure-chat-restore"
  expect "after the restore, the revoked token" "$(inbox_status "$stolen")" 401
  echo "a device revoked after the backup is still revoked after the restore (401)"

  echo "==> an invited registration that fails at the proxy (relay stopped)"
  # Error paths log differently from successful requests: make one happen, so the
  # leak gate below also covers Caddy's error log.
  compose stop relay >/dev/null 2>&1
  echo "the proxy answered $(registration_status "$(cat "$work/secrets/invite_token")") while the relay was down"
  compose_up relay

  echo "==> invite token rotation (the runbook: a new secret, then a redeploy)"
  local old_invite
  old_invite=$(cat "$work/secrets/invite_token")
  openssl rand -hex 32 | tr -d '\n' >"$work/secrets/.invite_token.new"
  chmod 0644 "$work/secrets/.invite_token.new"
  mv -f "$work/secrets/.invite_token.new" "$work/secrets/invite_token"
  SECRETS_SHA256=$(secrets_sha256)
  compose_up relay
  expect "after the rotation, the old invite token" "$(registration_status "$old_invite")" 403
  expect "after the rotation, the new invite token" \
    "$(registration_status "$(cat "$work/secrets/invite_token")")" 422
  echo "the relay was recreated: the old invite token is refused (403), the new one passes (422 for the empty body)"

  echo "==> no secret appears in any container log"
  local leaked=0
  (umask 077 && compose logs --no-color >"$work/containers.log" 2>&1)
  if ! logged /healthz; then
    echo "FAIL: the smoke test's first request is not in the logs, so nothing else would be found" >&2
    return 1
  fi
  for name in postgres_superuser_password db_owner_password db_app_password invite_token; do
    if logged "$(cat "$work/secrets/$name")"; then
      echo "LEAK: $name appears in the logs" >&2
      leaked=1
    fi
  done
  if logged "$old_invite"; then
    echo "LEAK: the rotated-out invite token appears in the logs" >&2
    leaked=1
  fi
  if logged "$stolen" || grep -qE 'Bearer [A-Za-z0-9_-]{20,}' "$work/containers.log"; then
    echo "LEAK: a bearer token appears in the logs" >&2
    leaked=1
  fi
  # The smoke test put a WebSocket ticket into a URL, as a faulty client might.
  if grep -qE '^caddy.*ticket=' "$work/containers.log"; then
    echo "LEAK: a WebSocket ticket from a URL appears in Caddy's log" >&2
    leaked=1
  fi
  if [ "$leaked" != 0 ]; then
    return 1
  fi
  echo "no secret, bearer token or ticket in $(wc -l <"$work/containers.log" | tr -d ' ') log lines"

  echo "==> nothing crashed"
  # Caddy, Python and PostgreSQL survive most crashes, so only their logs tell.
  if grep -E 'panic|Traceback|PANIC|terminated by signal' "$work/containers.log" |
    cut -c 1-300 >&2; then
    echo "FAIL: a crash is in the logs" >&2
    return 1
  fi
  echo "no crash in any container log"

  cat <<EOF

Rehearsal complete. The production stack is still running:
  relay        https://localhost:8443  (export SSL_CERT_FILE=$work/caddy-root.crt)
  invite token $work/secrets/invite_token
  logs         docker compose -p $COMPOSE_PROJECT_NAME logs -f relay caddy
  stop         deploy/rehearse.sh down
EOF
}

main "$@"
