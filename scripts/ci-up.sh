#!/usr/bin/env bash
# Starts the compose stack for CI and waits until it is healthy. A container that is still unhealthy after the wait
# (for example a worker that hung while loading) is restarted once before giving up.
# Usage: scripts/ci-up.sh [compose file arguments...]   e.g. -f docker-compose.yml -f docker-compose.durable.yml
set -uo pipefail
files=("$@")
if docker compose "${files[@]}" up --build -d --wait --wait-timeout 300; then exit 0; fi

echo "::warning::The stack did not become healthy; restarting the containers that are not healthy, once."
docker compose "${files[@]}" ps --all
unhealthy=$(docker compose "${files[@]}" ps --all --format '{{.Service}} {{.Health}} {{.State}}' \
  | awk '$2 == "unhealthy" || $2 == "starting" || ($3 != "running" && $3 != "exited") { print $1 }' | sort -u)
if [ -n "$unhealthy" ]; then
  echo "Restarting: $unhealthy"
  # shellcheck disable=SC2086
  docker compose "${files[@]}" restart $unhealthy
fi
docker compose "${files[@]}" up -d --wait --wait-timeout 300
