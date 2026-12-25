#!/usr/bin/env bash
# Whether any container keeps growing during a soak (docs/perf), for the load test on GitHub's runner.
#   scripts/memory.sh start    samples every container's memory once a minute
#   scripts/memory.sh report   MB a quarter, half and all of the way through, and the change since the first quarter:
#                              before that, caches and runtimes are still filling
# Uses docker stats. It only measures: it never fails the run.
set -uo pipefail
state=/tmp/memory

case "${1:-}" in
  start)
    rm -rf "$state"; mkdir -p "$state"; touch "$state/on"
    ( n=0; while [ -f "$state/on" ]; do
        docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' | sed "s/^/$n /"; n=$((n + 1)); sleep 60
      done ) > "$state/samples" 2>/dev/null < /dev/null &
    ;;
  report)
    [ -f "$state/on" ] || { echo "Run start first."; exit 0; }
    rm "$state/on"
    # "3 name 123.4MiB / 15.6GiB"
    awk '
      { v = $3 + 0; if ($3 ~ /GiB/) v *= 1024; else if ($3 ~ /KiB/) v /= 1024; else if ($3 !~ /MiB/) v /= 1048576
        mb[$2, $1] = v; names[$2]; if ($1 > last) last = $1 }
      END {
        q = int(last / 4); h = int(last / 2)
        printf "Memory in MB, %d samples a minute apart:\n  %-36s %8s %8s %8s %8s\n", last + 1, "container", "quarter", "half", "end", "change"
        for (n in names) printf "  %-36s %8.0f %8.0f %8.0f %+8.0f\n", n, mb[n, q], mb[n, h], mb[n, last], mb[n, last] - mb[n, q] | "sort -k5 -rn"
      }' "$state/samples"
    ;;
  *) echo "Usage: scripts/memory.sh start|report" >&2; exit 2 ;;
esac
