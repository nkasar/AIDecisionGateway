#!/usr/bin/env bash
# What fills the decision service's memory during a soak, why a replica restarted, and what its threads were doing when
# calls to Redis timed out (docs/perf). Linux only, for the load test on GitHub's runner; needs sudo and .NET.
#   scripts/pdp-diag.sh start     DURATION=<seconds of load>: .NET's own counters for every replica, all the time; a list
#                                 of what is on the heap, by type, of the FIRST replica only, at 25, 50, 75 and 95%,
#                                 if the load lasts 30 minutes or less
#   scripts/pdp-diag.sh report
# A heap list forces a full garbage collection, so the other replicas are left alone, to compare. It also needs memory in
# the process itself: near its limit that got a replica killed, 142 minutes into a soak (51961196952). So none in a long one.
# The images have no shell, so the tools run on the host and reach each process through /proc/<pid>/root.
# It only measures: it never fails the run. The heap files hold type names and sizes only, and are not kept.
set -uo pipefail
state=/tmp/pdp-diag
version=11.0.756701   # of dotnet-counters and dotnet-gcdump

replicas() { docker ps -a --format '{{.Names}}' | grep -E -- '-pdp-[0-9]+$' | sort; }
tool() { sudo -n env "PATH=$PATH" "DOTNET_ROOT=${DOTNET_ROOT:-}" DOTNET_ROLL_FORWARD=Major DOTNET_CLI_TELEMETRY_OPTOUT=1 "$state/tools/$1" "${@:2}"; }

# The process id on the host, with its diagnostics socket linked to where the tools look for it. Fails while it restarts.
attach() {
  local pid socket
  pid=$(docker inspect -f '{{.State.Pid}}' "$1" 2>/dev/null) && [ "${pid:-0}" -gt 0 ] || return 1
  socket=$(sudo -n ls "/proc/$pid/root/tmp" 2>/dev/null | grep -m1 -E '^dotnet-diagnostic-1-.*-socket$') || return 1
  sudo -n ln -sfn "/proc/$pid/root/tmp/$socket" "/tmp/dotnet-diagnostic-$pid-1-socket" && echo "$pid"
}

# Memory outside .NET's heap, MB: malloc (native libraries: its main heap and its arenas of 64 MB of address space), code
# .NET compiled (memfd), and the rest of the private memory, which includes .NET's own heap.
native() {
  sudo -n python3 -I - "$1" <<'PY'
import re, sys
areas = []
for line in open(f"/proc/{sys.argv[1]}/smaps"):
    m = re.match(r"([0-9a-f]+)-([0-9a-f]+) (\S+) \S+ \S+ \S+ *(.*)", line)
    if m: areas.append([int(m[1], 16), int(m[2], 16), m[3], m[4].strip(), 0])
    elif line.startswith(("Private_Dirty:", "Private_Clean:")) : areas[-1][4] += int(line.split()[1])
size, malloc, arenas, code, other = 64 << 20, 0, 0, 0, 0
for i, (start, end, mode, name, kb) in enumerate(areas):
    after = areas[i + 1] if i + 1 < len(areas) else None
    arena = not name and start % size == 0 and mode.startswith("rw") and (end == start + size or
        (after and not after[3] and after[0] == end and after[1] == start + size and after[2].startswith("---")))
    if name == "[heap]" or arena: malloc += kb; arenas += arena
    elif "memfd" in name or "doublemapper" in name: code += kb
    elif not name: other += kb
print("malloc", malloc // 1024, "arenas", arenas, "code", code // 1024, "other", other // 1024)
PY
}

# One file per stretch of time, so a crash loses little. The first line: memory as the kernel counts it for the limit.
counters() {
  local pid at
  while [ -f "$state/on" ]; do
    pid=$(attach "$1") || { sleep 2; continue; }
    at=$(date +%s)
    awk '$1 == "anon" || $1 == "file" || $1 == "kernel" { printf "%s %d ", $1, $2 / 1048576 }' \
      "/sys/fs/cgroup/system.slice/docker-$(docker inspect -f '{{.Id}}' "$1").scope/memory.stat" > "$state/$1.$at.kernel"
    native "$pid" >> "$state/$1.$at.kernel"
    tool dotnet-counters collect -p "$pid" --counters System.Runtime --refresh-interval 5 --format csv \
      --duration "$(printf '00:%02d:%02d' $((stretch / 60)) $((stretch % 60)))" -o "$state/$1.$at.csv" || sleep 5
  done
}

heap() {
  local at pid
  for at in 25 50 75 95; do
    while [ $(($(date +%s) - began)) -lt $((DURATION * at / 100)) ]; do [ -f "$state/on" ] || return; sleep 5; done
    # The heap's events carry the process id inside the container, 1, and the tool drops those of any other id: so ask
    # for 1, with the replica's socket under that name. (The host's own process 1 is not .NET.)
    pid=$(attach "$1") && sudo -n ln -sfn "$(readlink "/tmp/dotnet-diagnostic-$pid-1-socket")" /tmp/dotnet-diagnostic-1-1-socket \
      && tool dotnet-gcdump collect -v -p 1 -t 120 -o "$state/heap.gcdump"
    echo "collect at $at%: exit code $?, $(sudo -n stat -c %s "$state/heap.gcdump" 2>&1) bytes"
    tool dotnet-gcdump report "$state/heap.gcdump" > "$state/heap.$at"; echo "report at $at%: exit code $?, $(wc -l < "$state/heap.$at") lines"
    sudo -n rm -f "$state/heap.gcdump" /tmp/dotnet-diagnostic-1-1-socket
  done
}

case "${1:-}" in
  start)
    : "${DURATION:?seconds of load}"
    rm -rf "$state"; mkdir -p "$state"; touch "$state/on"; began=$(date +%s); echo "$began" > "$state/began"
    stretch=$((DURATION / 30)); [ $stretch -lt 60 ] && stretch=60; [ $stretch -gt 300 ] && stretch=300
    for t in dotnet-counters dotnet-gcdump; do
      dotnet tool install "$t" --version "$version" --tool-path "$state/tools" || { echo "::warning::$t could not be installed: no memory detail."; exit 0; }
    done
    docker events --filter type=container --filter event=oom --filter event=die --filter event=start \
      --format '{{.Time}} {{.Action}} {{.Actor.Attributes.name}} {{.Actor.Attributes.exitCode}}' > "$state/events" 2>/dev/null < /dev/null &
    for r in $(replicas); do counters "$r" >> "$state/tools.log" 2>&1 < /dev/null & done
    [ "$DURATION" -gt 1800 ] || heap "$(replicas | head -1)" >> "$state/tools.log" 2>&1 < /dev/null &
    # Redis itself: any command it took over 5 ms to run. A client that waits 5 s without one here waited on itself.
    docker exec "$(docker ps --format '{{.Names}}' | grep -m1 -E -- '-redis-1$')" redis-cli config set slowlog-log-slower-than 5000 || true
    ;;
  report)
    [ -f "$state/on" ] || { echo "Run start first."; exit 0; }
    rm "$state/on"; began=$(cat "$state/began")
    for r in $(replicas); do
      echo "$r, MB (threads, queue: the most in that stretch; queue = work waiting for a thread):"
      printf '  %6s %8s %8s %8s | %8s %8s %8s %8s | %8s %8s %8s %8s | %8s %8s\n' minute anon file kernel gen0+1 gen2 large committed \
        malloc arenas code other threads queue
      for f in "$state/$r".*.csv; do
        [ -f "$f" ] || continue
        at=${f%.csv}; at=${at##*.}
        awk -F, -v minute=$(((at - began) / 60)) -v kernel="$(paste -sd' ' "$state/$r.$at.kernel")" '
          function top(k, v) { if (v > most[k]) most[k] = v }
          { v = $NF + 0; n = $3 }
          n ~ /last_collection.heap.size/ { k = n ~ /gen[01]\]?/ ? "young" : n ~ /gen2/ ? "gen2" : "large"; sum[k] += v
                                            if (n ~ /gen2/) samples++; next }
          n ~ /committed_size/ { sum["committed"] += v; c["committed"]++ }
          n ~ /thread_pool.thread.count/ { top("threads", v) }
          n ~ /thread_pool.queue.length/ { top("queue", v) }
          function mb(k, by) { return by ? sum[k] / by / 1048576 : 0 }
          END { split(kernel, w, " "); for (i = 1; i in w; i += 2) K[w[i]] = w[i + 1]
            printf "  %6d %8d %8d %8d | %8.1f %8.1f %8.1f %8.1f | %8d %8d %8d %8d | %8d %8d\n", minute, K["anon"], K["file"], K["kernel"], mb("young", samples), mb("gen2", samples),
              mb("large", samples), mb("committed", c["committed"]), K["malloc"], K["arenas"], K["code"], K["other"], most["threads"], most["queue"] }' "$f"
      done
    done
    echo "Counter names: $(cat "$state"/*.csv 2>/dev/null | awk -F, '$2 == "System.Runtime" { print $3 }' | sort -u | paste -sd'|')"

    if ls "$state"/heap.[0-9]* > /dev/null 2>&1; then
    echo "On the heap of $(replicas | head -1) after a full collection, KB, the 40 types that grew most (objects at the end):"
    awk 'FNR == 1 { file++; name[file] = FILENAME; sub(/.*heap\./, "", name[file]) }
      { size = $1; count = $2; gsub(/,/, "", size); gsub(/,/, "", count) }
      size ~ /^[0-9]+$/ && $0 ~ /GC Heap bytes/ { total[file] = size; next }
      size ~ /^[0-9]+$/ && count ~ /^[0-9]+$/ && NF > 2 {
        type = $3; for (i = 4; i <= NF; i++) type = type " " $i
        sub(/ *\(Bytes > [^)]*\)/, "", type); sub(/ *\[[^][]*\.dll\]$/, "", type)
        all = size * count / 1024   # the tool gives the size of one object
        kb[type, file] += all; listed[file] += all; objects[type, file] += count; types[type] }
      END {
        printf "  "; for (f = 1; f <= file; f++) printf "%9s%%", name[f]; print "     change   objects  type"
        printf "  "; for (f = 1; f <= file; f++) printf "%10.0f", total[f] / 1024; print "                       all, as the tool counts it"
        printf "  "; for (f = 1; f <= file; f++) printf "%10.0f", listed[f]; print "                       all types added up (should be close)"
        for (t in types) { d = kb[t, file] - kb[t, 1]; line = ""
          for (f = 1; f <= file; f++) line = line sprintf("%10.0f", kb[t, f])
          printf "  %s %+10.0f %9d  %s\n", line, d, objects[t, file], substr(t, 1, 120) | ("sort -k" (file + 1) " -rg | head -40") }
      }' "$state"/heap.[0-9]*
    else echo "No heap lists: only in soaks of 30 minutes or less."; fi

    echo "Restarts (docker), and processes the kernel stopped for memory:"
    awk -v began="$began" '{ printf "  minute %d: %s %s %s\n", ($1 - began) / 60, $2, $3, $2 == "die" ? "exit code " $4 : "" }' "$state/events"
    sudo -n dmesg 2>/dev/null | grep -iE 'out of memory|oom-kill|oom_reaper' | cut -c1-300 | tail -10 | sed 's/^/  /'
    awk '$2 == "die" { print $1, $3 }' "$state/events" | tail -4 | while read -r at name; do
      echo "Last lines of $name before it stopped:"
      docker logs --timestamps --since $((at - 60)) --until $((at + 1)) "$name" 2>&1 | tail -15 | cut -c1-300 | sed 's/^/  /'
    done

    for r in $(replicas); do
      echo "Redis timeouts logged by $r (the replay cache logs at most one in 30 s): $(docker logs "$r" 2>&1 | grep -c RedisTimeoutException)"
      docker logs --timestamps "$r" 2>&1 | grep RedisTimeoutException | tail -5 \
        | sed -E 's/^([^ ]+).*(Timeout [a-z]+ ?[A-Z]*).*(qs: [0-9]+).*(WORKER: \([^)]*\)), (POOL: \([^)]*\)).*/  \1 \2 \3 \4 \5/' | cut -c1-300
    done
    redis=$(docker ps --format '{{.Names}}' | grep -m1 -E -- '-redis-1$')
    echo "Commands Redis itself took over 5 ms to run: $(docker exec "$redis" redis-cli slowlog len)"
    echo "Messages from the tools:"
    grep -vE '^(File saved|Starting a counter)|^ *$' "$state/tools.log" 2>/dev/null | cut -c1-250 | awk '++n[$0] <= 4' | tail -80 | sed 's/^/  /'
    exit 0   # with no messages the grep above finds nothing, which failed the run (52037266508)
    ;;
  *) echo "Usage: DURATION=<seconds> scripts/pdp-diag.sh start | scripts/pdp-diag.sh report" >&2; exit 2 ;;
esac
