#!/usr/bin/env bash
# Whether any container keeps growing during a soak (docs/perf), for the load test on GitHub's runner.
#   scripts/memory.sh start    samples every container's memory once a minute
#   scripts/memory.sh report   MB a quarter, half, three quarters and all of the way through (each the mean of the last
#                              5 samples), and the change since the first quarter: before that, caches and runtimes are
#                              still filling. Also names restarted containers: a restart starts their memory over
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
      function mean(name, at,   i, sum, count) {
        for (i = at; i > at - 5 && i >= 0; i--) if ((name, i) in mb) { sum += mb[name, i]; count++ }
        return count ? sum / count : 0
      }
      { v = $3 + 0; if ($3 ~ /GiB/) v *= 1024; else if ($3 ~ /KiB/) v /= 1024; else if ($3 !~ /MiB/) v /= 1048576
        mb[$2, $1] = v; names[$2]; if ($1 > last) last = $1 }
      END {
        printf "Memory in MB, %d samples a minute apart:\n  %-42s %8s %8s %8s %8s %8s\n", last + 1, "container", "quarter", "half", "3/4", "end", "change"
        for (n in names) {
          q = mean(n, int(last / 4)); e = mean(n, last)
          printf "  %-42s %8.0f %8.0f %8.0f %8.0f %+8.0f\n", n, q, mean(n, int(last / 2)), mean(n, int(last * 3 / 4)), e, e - q | "sort -k6 -rg"
        }
      }' "$state/samples"
    docker ps -aq | xargs -r docker inspect -f '{{.RestartCount}} {{.State.OOMKilled}} {{.HostConfig.Memory}} {{.Name}}' | awk '
      $3 > 0 { limited++ }
      $1 > 0 || $2 == "true" { bad++; printf "  RESTARTED %s: %d times, out of memory: %s (a restart may clear this flag: see pdp-diag.sh)\n", substr($4, 2), $1, $2 }
      END { printf "  %d containers restarted or ran out of memory; %d have a memory limit.\n", bad, limited }'
    ;;
  *) echo "Usage: scripts/memory.sh start|report" >&2; exit 2 ;;
esac
