#!/usr/bin/env bash
# Two people exchange messages with the installed commands, over a development relay on
# this machine. CI runs it on Windows, where files, locks and terminals work differently.
set -euo pipefail

export SECURE_CHAT_PASSPHRASE=${SECURE_CHAT_PASSPHRASE:?set a throwaway passphrase}
url=http://localhost:8000
cd "$(mktemp -d)"

secure-chat-api >relay.log 2>&1 &
relay=$!
trap 'kill "$relay" || true' EXIT
curl --silent --fail --output /dev/null --retry 30 --retry-delay 1 --retry-all-errors "$url/readyz"

chat() { # <person> <command> [argument...]
  local person=$1
  shift
  secure-chat-client --state "$person.json" "$@"
}

receives() { # <person> <text>...
  local person=$1 shown text
  shift
  shown=$(chat "$person" sync)
  echo "$shown"
  for text in "$@"; do grep --quiet --fixed-strings -- "$text" <<<"$shown"; done
}

for person in alice bob; do
  chat "$person" init "$person-laptop"
  chat "$person" register --server "$url"
done
# An emoji that a Windows console may not be able to show must not stop anything.
chat alice send bob-laptop "$(printf 'hello \360\237\230\200')"
receives bob "<alice-laptop> hello "
chat bob send alice-laptop "hello back"
receives alice "<bob-laptop> hello back"

# Two commands at once: without the lock on the state file, one message would be lost.
chat alice send bob-laptop "one" &
first=$!
chat alice send bob-laptop "two"
wait "$first"
receives bob "<alice-laptop> one" "<alice-laptop> two"
echo "both people received everything"
