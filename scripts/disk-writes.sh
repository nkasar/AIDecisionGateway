#!/usr/bin/env bash
# Who writes to the disk while the load test runs (docs/perf). Linux only, for the nightly run on GitHub's runner.
#   scripts/disk-writes.sh start    notes where every counter stands, and samples the disks once a second
#   scripts/disk-writes.sh report   what was written since then: per disk, per container, and to the containers' logs
# A container's log is written by Docker, not by the container, so it is counted on its own.
# Uses the running compose stack (COMPOSE_FILE). It only measures: what it can't read it leaves out.
set -uo pipefail
state=/tmp/disk-writes

# name, writes completed, KB written, ms spent writing: whole disks only
disks() { awk '$3 ~ /^(sd[a-z]+|vd[a-z]+|nvme[0-9]+n[0-9]+)$/ { print $3, $8, $10 / 2, $11 }' /proc/diskstats; }

# name, writes, KB written, KB of log
containers() {
  docker compose ps -q | while read -r id; do
    read -r name log < <(docker inspect -f '{{.Name}} {{.LogPath}}' "$id")
    io=$(cat "/sys/fs/cgroup/system.slice/docker-$id.scope/io.stat" 2>/dev/null \
      | awk '{ for (i = 2; i <= NF; i++) { split($i, f, "="); if (f[1] == "wios") n += f[2]; if (f[1] == "wbytes") b += f[2] } }
             END { print n + 0, b / 1024 }')
    size=$(sudo -n stat -c %s "$log" 2>/dev/null || echo 0)
    echo "${name#/} $io $((size / 1024))"
  done
}

case "${1:-}" in
  start)
    rm -rf "$state"; mkdir -p "$state"
    disks > "$state/disks"; containers > "$state/containers"; date +%s > "$state/began"
    ( while [ -f "$state/began" ]; do echo "t $(date +%s)"; disks; sleep 1; done ) > "$state/samples" 2>/dev/null < /dev/null &
    # Runners differ, and results only compare on the same kind.
    echo "Machine: $(nproc) x $(awk -F': ' '/^model name/ { print $2; exit }' /proc/cpuinfo), disks: $(disks | cut -d' ' -f1 | tr '\n' ' ')"
    ;;
  report)
    [ -f "$state/began" ] || { echo "Run start first."; exit 0; }
    seconds=$(( $(date +%s) - $(cat "$state/began") )); rm "$state/began"
    echo "Disk writes over ${seconds} s:"
    disks | awk 'NR == FNR { n[$1] = $2; kb[$1] = $3; ms[$1] = $4; next }
      $2 > n[$1] { w = $2 - n[$1]; printf "  disk %-10s %8d writes  %8.1f MB  %6.1f ms a write on average\n", $1, w, ($3 - kb[$1]) / 1024, ($4 - ms[$1]) / w }' "$state/disks" -
    # Each second's writes and mean wait: a cap on writes shows as many seconds at the same top rate, with long waits.
    awk '$1 == "t" { next } ($1 in n) && $2 > n[$1] { print $1, $2 - n[$1], ($4 - ms[$1]) / ($2 - n[$1]) } { n[$1] = $2; ms[$1] = $4 }' "$state/samples" > "$state/rates"
    for d in $(cut -d' ' -f1 "$state/rates" | sort -u); do
      awk -v d="$d" '$1 == d { print $2, $3 }' "$state/rates" | sort -n | awk -v d="$d" '
        { r[NR] = $1; if ($2 > 10) slow++ }
        END { printf "  disk %-10s writes a second: p50 %d  p90 %d  p99 %d  max %d; %d of %d s with a mean wait over 10 ms\n", d, r[int((NR+1)*.5)], r[int((NR+1)*.9)], r[int((NR+1)*.99)], r[NR], slow, NR }'
    done
    echo "  Dashboard errors about its in-memory database being full: $(docker compose logs --no-color aspire-dashboard 2>/dev/null | grep -ciE 'disk is full|no space left')"
    echo "  By container (the largest):           writes        MB    log MB"
    containers | awk 'NR == FNR { n[$1] = $2; kb[$1] = $3; log_[$1] = $4; next }
      { printf "%d %s %.1f %.1f\n", $2 - n[$1], $1, ($3 - kb[$1]) / 1024, ($4 - log_[$1]) / 1024 }' "$state/containers" - \
      | awk '{ print $3 + $4, $0 }' | sort -rn | head -12 | awk '{ printf "  %-36s %8d  %8.1f  %8.1f\n", $3, $2, $4, $5 }'
    ;;
  *) echo "Usage: scripts/disk-writes.sh start|report" >&2; exit 2 ;;
esac
