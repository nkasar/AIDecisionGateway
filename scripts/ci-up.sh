#!/usr/bin/env bash
# Starts the compose stack for CI and waits until it is healthy.
#
# The two model services load large models when they start: the injection classifier (guardrails-ml, about 0.9 GB)
# and Presidio (presidio-analyzer, a spaCy model, about 1.5 GB). Started alongside a dozen other containers on a CI
# runner, Presidio's worker sometimes hangs while loading and never answers /health, and a restart in the same
# crowded moment can hang the same way. So they start first, on their own, and the rest of the stack after them.
# A container still unhealthy after a wait is recreated, up to three attempts in all, before giving up.
# Usage: scripts/ci-up.sh [compose file arguments...]   e.g. -f docker-compose.yml -f docker-compose.durable.yml
set -uo pipefail
files=("$@")
models=(guardrails-ml presidio-analyzer)
attempts=3

compose() { docker compose "${files[@]}" "$@"; }

# Services that are not healthy yet: unhealthy, still starting, or not running (one-shot jobs that exited are fine).
not_healthy() {
  compose ps --all --format '{{.Service}} {{.Health}} {{.State}}' \
    | awk '$2 == "unhealthy" || $2 == "starting" || ($3 != "running" && $3 != "exited") { print $1 }' | sort -u
}

# Brings up the given services (all of them when none are named), recreating whatever is not healthy between attempts.
up() {
  local what=("$@") attempt stuck
  for attempt in $(seq 1 "$attempts"); do
    if compose up --build -d --wait --wait-timeout 300 "${what[@]}"; then return 0; fi
    if [ "$attempt" -eq "$attempts" ]; then break; fi
    echo "::warning::Not healthy after attempt $attempt of $attempts (${what[*]:-the whole stack})."
    compose ps --all
    stuck=$(not_healthy)
    if [ -n "$stuck" ]; then
      echo "Recreating: $stuck"
      # Recreate rather than restart: a fresh container, not the same process state.
      # shellcheck disable=SC2086
      compose up -d --force-recreate --no-deps $stuck || true
    fi
  done
  echo "::error::The stack did not become healthy after $attempts attempts."
  compose ps --all
  for s in $(not_healthy); do echo "---- $s"; compose logs --no-color --tail 50 "$s"; done
  return 1
}

# Only the model services that exist in these compose files (a smaller stack may have neither).
present=()
services=$(compose config --services)
for m in "${models[@]}"; do
  if grep -qx "$m" <<<"$services"; then present+=("$m"); fi
done

if [ "${#present[@]}" -gt 0 ]; then
  echo "Starting the model services first: ${present[*]}"
  up "${present[@]}" || exit 1
fi
up || exit 1
