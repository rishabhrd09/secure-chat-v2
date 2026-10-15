#!/usr/bin/env bash
# Rehearse the production deployment on this machine (Docker or Colima):
# build the image, generate throwaway secrets, start the production stack with
# Caddy's local CA, run the smoke test, then a backup-and-restore drill.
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

count_devices() {
  compose exec -T --user postgres postgres \
    psql --dbname=secure_chat --tuples-only --no-align --command="SELECT count(*) FROM devices"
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

  echo "==> starting the production stack (Caddy with its local CA)"
  compose up --detach --wait --quiet-pull 2>/dev/null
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
  "$here/bin/secure-chat-backup"
  local before after
  before=$(count_devices)
  compose exec -T --user postgres postgres \
    psql --dbname=secure_chat --quiet --command="TRUNCATE audit_events, encrypted_messages, devices"
  "$here/bin/secure-chat-restore"
  after=$(count_devices)
  if [ "$before" != "$after" ]; then
    echo "restore drill FAILED: $before devices before, $after after" >&2
    return 1
  fi
  echo "restore drill passed: $after devices back after deleting every row"

  echo "==> an invited registration that fails at the proxy (relay stopped)"
  # Error paths log differently from successful requests: make one happen, so the
  # leak gate below also covers Caddy's error log.
  compose stop relay >/dev/null 2>&1
  (umask 077 && printf 'X-Invite-Token: %s\n' "$(cat "$work/secrets/invite_token")" >"$work/invite.header")
  local status
  status=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$work/caddy-root.crt" \
    -H @"$work/invite.header" -H 'content-type: application/json' -d '{}' \
    https://localhost:8443/v1/devices/register)
  rm -f "$work/invite.header"
  echo "the proxy answered $status while the relay was down"
  compose up --detach --wait relay >/dev/null 2>&1

  echo "==> no secret appears in any container log"
  local logs leaked=0
  logs=$(compose logs --no-color 2>&1)
  for name in postgres_superuser_password db_owner_password db_app_password invite_token; do
    if printf '%s' "$logs" | grep -qF "$(cat "$work/secrets/$name")"; then
      echo "LEAK: $name appears in the logs" >&2
      leaked=1
    fi
  done
  if printf '%s' "$logs" | grep -qE 'Bearer [A-Za-z0-9_-]{20,}'; then
    echo "LEAK: a bearer token appears in the logs" >&2
    leaked=1
  fi
  if [ "$leaked" != 0 ]; then
    return 1
  fi
  echo "no secret or bearer token found in $(printf '%s\n' "$logs" | wc -l | tr -d ' ') log lines"

  cat <<EOF

Rehearsal complete. The production stack is still running:
  relay        https://localhost:8443  (export SSL_CERT_FILE=$work/caddy-root.crt)
  invite token $work/secrets/invite_token
  logs         docker compose -p $COMPOSE_PROJECT_NAME logs -f relay caddy
  stop         deploy/rehearse.sh down
EOF
}

main "$@"
