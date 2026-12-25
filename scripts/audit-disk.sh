#!/usr/bin/env bash
# How long PostgreSQL waits for its disk, for the nightly load test (docs/perf). A decision is answered only once its
# audit record is committed, so slow commits make slow decisions.
#   scripts/audit-disk.sh baseline   small commits alone, 100 a second for 20 s, before the load; starts logging
#                                    statements over 10 ms. On GitHub, passes the p99 on as DISK_P99_MS
#   scripts/audit-disk.sh report     commits and chain-lock waits over 10 ms since then
# Uses the running compose stack (COMPOSE_FILE). It only measures: it never fails the run on a slow disk.
set -euo pipefail
db() { docker compose exec -T postgres "$@"; }

case "${1:-}" in
  baseline)
    # A WAL-only transaction of about one audit record's size: a commit and its wait for the disk, no table.
    line=$(db sh -c 'rm -rf /tmp/disk && mkdir /tmp/disk && cd /tmp/disk &&
      echo "SELECT pg_logical_emit_message(true, '"'disk', repeat('x', 2000)"');" > commit.sql &&
      pgbench -n -U gateway -d auditdb -f commit.sql -c 4 -R 100 -T 20 -l > out.txt 2>&1 || { cat out.txt; exit 1; }
      cat pgbench_log.* | awk "{ print (\$3 - \$7) / 1000 }" | sort -n |
        awk "{ a[NR] = \$1 } END { if (!NR) exit 1; printf \"Commits alone, before the load (ms): p50 %.1f  p90 %.1f  p99 %.1f  max %.1f  (%d commits)\n\", a[int((NR+1)*.5)], a[int((NR+1)*.9)], a[int((NR+1)*.99)], a[NR], NR }"') || { echo "$line"; exit 1; }
    echo "$line"
    if [ -n "${GITHUB_ENV:-}" ]; then
      echo "DISK_P99_MS=$(sed -nE 's/.* p99 ([0-9.]+) .*/\1/p' <<< "$line")" >> "$GITHUB_ENV"
    fi
    db psql -q -U gateway -d auditdb -c "ALTER SYSTEM SET log_min_duration_statement = 10" -c "SELECT pg_reload_conf()" > /dev/null
    ;;
  report)
    docker compose logs --no-color --no-log-prefix postgres | awk '
      / LOG:  duration: / {
        ms = 0; for (i = 1; i < NF; i++) if ($i == "duration:") { ms = $(i + 1) + 0; break }
        what = /statement: COMMIT/ ? "commit" : /pg_advisory_xact_lock/ ? "chain lock wait" : "other statement"
        total++; n[what]++; if (ms > max[what]) max[what] = ms; if (ms > 25) slow[what]++
      }
      END {
        print "PostgreSQL statements over 10 ms during the load:"
        if (!total) print "  none"
        for (w in n) printf "  %-16s %6d   over 25 ms: %5d   slowest %.1f ms\n", w, n[w], slow[w] + 0, max[w]
      }'
    ;;
  *) echo "Usage: scripts/audit-disk.sh baseline|report" >&2; exit 2 ;;
esac
