# Performance baseline (P3.0, end of Phase 2)

Measured before Phase 3 adds any stage, so later changes can be compared with it. Main at `d9a73c4`, a 14-core Windows
laptop with Docker Desktop, December 12, 2026.

## Method

`tests/DecisionGateway.LoadTests`: agent `report-bot` with a DPoP-bound token, 8 workers, 10 s warm-up, 300 s measured per
scenario. Tool calls stay at 4 a second, under the tier's limit of 5 a second, so no call is refused by a limit.
Latencies are measured by the client, so they include the client's own work (signing a DPoP proof for every request) and
Docker Desktop's port forwarding. The PDP's own time comes from its trace spans (`gateway.decide` and one
`gateway.stage …` span per stage), read from the Aspire dashboard's telemetry API for the same 5 minutes.

```powershell
dotnet run -c Release --project tests/DecisionGateway.LoadTests -- --scenarios decide --duration 300 --warmup 10
```

## Results

Client view, in ms:

| Stack | Scenario | Requests | p50 | p90 | p99 | Max | Target (p99 < 25 ms) |
|---|---|---|---|---|---|---|---|
| Compose (audit in PostgreSQL, rest in memory) | `decide` | 1,201 | 13.0 | 16.9 | **26.4** | 129 | just missed |
| Durable (+ Redis for limits and kill switch, OpenFGA on PostgreSQL) | `decide` | 1,200 | 13.4 | 17.2 | **41.9** | 104 | missed |
| Compose | `proxy` (HTTP proxy, 403 from the tool) | 1,201 | 13.4 | 18.8 | 66.7 | 399 | none set |
| Compose | `visible` (tool list, no limit) | 829,248 (2,764/s) | 2.5 | 3.7 | 10.2 | 152 | none set |

A first `decide` run gave p99 60.4 ms, but builds of the spike projects ran on the same machine during it, so it is
left out. `proxy` and `visible` come from that same run, after the builds had finished.

Inside the PDP, `decide` scenario, in ms:

| Span | Compose p50 / p99 | Durable p50 / p99 |
|---|---|---|
| `POST /v1/decisions` (whole request) | 10.3 / 22.7 | 10.7 / 39.3 |
| `gateway.decide` | 8.8 / 21.4 | 9.3 / 38.0 |
| All stages together (sum of the stage p50s / p99s) | ~0.7 / ~1.6 | ~1.4 / ~4.1 |
| — Policy (Cedar, WASM) | 0.53 / 0.88 | 0.54 / 0.91 |
| — Budget (in memory / Redis) | 0.07 / 0.31 | 0.82 / 1.79 |
| — Relationship (OpenFGA, cached) | 0.03 / 0.21 | 0.03 / 0.23 |

## Finding: the audit append is most of every decision

Every stage finishes within about half a millisecond; the rest of `gateway.decide` is the audit write that follows
(`PostgresAuditSink.AppendAsync`). One append is a transaction: a chain-wide advisory lock, a read of the last hash, an
insert and a commit, so four round trips and a flush to disk. Traces of the slowest decisions (80 and 126 ms) show the
stages done at 0.5 ms and the time spent after them, which fits slow commits on Docker Desktop's virtual disk.

Two consequences for Phase 3:

1. **Latency.** The stages Phase 3 adds (guardrails, taint, risk) have room, but the 25 ms p99 is already spent on audit.
2. **Throughput.** The advisory lock serialises every decision across every PDP replica. At about 8 ms per append the
   gateway tops out near 125 decisions a second, however many replicas run. P3.7's two replicas would not help.

P3.7 should fix this first: for example, write audit records through an ordered in-process queue that appends in
batches (one transaction and one lock per batch), keeping "no audit, no permit" for risky tools by waiting for the batch
that holds the record. Then measure again with a load that is not held to 4 calls a second.

## Not measured here

- The `gateway.enforcement.overhead` histogram: its buckets (…10, 25, 50 ms) are too coarse to read a p99 from, so the
  spans above are used instead. Finer buckets are a small P3.7 change.
- Concurrency above 4 calls a second for `decide` and `proxy`: the tier limit holds them there. A load-test agent at a
  higher tier, or a test-only limit, is needed for throughput tests in P3.7.
- Linux hosts. Docker Desktop on Windows adds latency to every hop, the disk flush included.

## P3.7 HA and the SLOs

Measured December 14, 2026, on the same laptop (14 cores, Docker Desktop with 8 GB), with the durable stack and the HA
overlay: two replicas each of the decision service, the HTTP proxy and the MCP proxy behind nginx. The audit is now
written in batches (one transaction and one chain lock per batch). `load-bot` has no rate or loop limit, so the load
is set by `--rate` (an open model: 16 workers, paced).

```powershell
dotnet run -c Release --project tests/DecisionGateway.LoadTests -- --load-bot --rate 200 --concurrency 16 --duration 60
```

### Throughput

With the workers unpaced (as fast as they go), one agent got **667 decisions a second** (`decide`, p99 41 ms) and 501
a second when every decision asks OpenFGA. The P3.0 ceiling of about 125 a second, set by one chain lock per record,
is gone.

### Latency against the SLOs

| Run | Rate | `decide` p99 (target 25) | `uncached` p99 (target 75) | Notes |
|---|---|---|---|---|
| 60 s, first run | 200/s | **23.4** | **39.4** | `visible` p99 7.6 |
| 60 s, after the soak (336k audit records) | 200/s | 51.6 | – | |
| 60 s, replicas restarted | 200/s | 48.0 / 34.7 | – | two runs back to back |
| 60 s | 100/s | 42.5 | 29.2 | |

The uncached target is met in every run. The cached target was met in the first run only. The p50 stays 9–13 ms; the
tail is what moves, and it moved between runs on an unchanged stack (restarting the replicas didn't bring it back).
Each decision-service replica uses about 0.85 of a core at 100 decisions a second (some 8 ms of CPU per decision,
against about 1 ms in the stages' own spans), and the laptop runs the client, the stack and other work. PostgreSQL's
average commit is about 1 ms (`pgbench`, one client), which hid the cause: see the profile below.

**Open:** the p99 needs measuring on a quiet Linux host. The nightly workflow (`.github/workflows/load.yml`,
100 decisions a second on GitHub's runner) gives that number from now on.

### Profile of the slow decisions (December 22, 2026)

The decision path alone (two replicas behind nginx, durable stack, no guardrail services) at 100 decisions a second on
the same laptop, which was also running other containers. Every span was kept and each decision split into its parts.

**The tail of cached decisions is the wait for the audit commit to reach the disk.** Mean of the slowest 1% of permits:

| Part | ms |
|---|---|
| Whole request | 123.0 |
| After the last stage (nearly all the audit append) | 117.1 |
| Token and proof checks | 3.1 |
| All stages together | about 2.8 |

- PostgreSQL logged the same thing: 106 of 8,997 commits took over 8 ms, the slowest 152 ms, while the other
  replica's batch waited for the chain lock.
- With `synchronous_commit = off` (a test only: a database crash could lose the last records) `decide` p99 was 19.4 ms;
  before and after it, with the wait on, 109.2 and 66.5 ms.
- Commits alone at 100 a second, with the gateway idle: p50 1.9, p90 7.2, p99 17.3, max 29.7 ms. The disk uses most of
  the 25 ms before the gateway does anything.
- One replica is no better than two: p99 74 and 70 ms against 150 and 65 ms (30 s runs, alternating).
- `uncached` (p99 50.2 ms): in the slowest 1%, 45.6 of 65.8 ms came after the stages (the audit append and one Redis
  write) and 9.9 ms was OpenFGA. The p90 of 43 to 56 ms seen on slow nights in CI was not reproduced here.
- CPU is not what makes the tail. Of the CPU samples left after removing idle threads, about 28% were telemetry export,
  30% sockets and 16% the audit writer. The filter is approximate, so read these as an order, not as exact shares.

Since then the audit append is timed on its own: stage `Audit` in the decision's
`stages` and in `gateway.decision.stage.duration`, and the span `gateway.audit`. `gateway.decision.duration` now
includes it (it was meant to, but stopped before the write). The load test prints each stage's share of the slowest 1%,
and the nightly run measures the bare disk first and counts slow commits (`scripts/audit-disk.sh`). A check of all this
on the laptop: `decide` p99 74.2 ms, with `Audit` 84.3 ms of the mean in the slowest 1%; PostgreSQL logged 46 commits
over 10 ms, the slowest 80.2 ms.

**On GitHub's runner (load run 51121294932) it is the audit write too, but not because the disk is slow by itself.**

| Scenario | p99 | Mean in the slowest 1%: `Audit` | `Audit` p50 |
|---|---|---|---|
| `decide` | 36.8 ms | 38.6 ms | 1.6 ms |
| `uncached` | 79.9 ms | 83.5 ms | 1.8 ms |
| `guardrails` | 253.1 ms | 8.4 ms (the checks: 278.6 ms) | 4.1 ms |

- Commits alone, before the load: p99 2.0 ms, max 5.3 ms. During the decisions 1,041 commits took over 10 ms and 799
  over 25 ms.
- In the last 14 s of `uncached`, the part of the log that was kept, the slow commits end on a 250 ms beat. That looks
  like a storage quota refilled four times a second. **Likely, not proven:** the disk's writes weren't measured.
- Of seven runs, five of the six in Azure regions missed both decision targets and one met them (18.5 and 38.1 ms). The
  only one in an AWS region was the fastest (11.5 and 15.7 ms). Too few to prove it, but it fits.
- `uncached` asks OpenFGA on every call, so more is logged to the same disk. That could be why it is worse; not measured.
- `guardrails` is a separate problem: the time is in the content checks.

**What writes to that disk: the Aspire dashboard (runs of 5674846, two with quiet logs and two with the old ones).**

| Run | Logs | Runner's disk | `decide` p99 | `uncached` p99 | `guardrails` p99 |
|---|---|---|---|---|---|
| 51130926352 | quiet | NVMe | 17.6 | 32.7 | 97.8 |
| 51130940167 | quiet | NVMe | 20.7 | 41.2 | 111.8 |
| 51130932280 | verbose | sda | 37.8 | 83.3 | 240.5 |
| 51130947738 | verbose | sda | 38.9 | 86.0 | 259.3 |

- **This does not show that quiet logs help.** By chance both quiet runs got the runners with NVMe disks. The verbose
  logs came to about 18 MB of some 18,500 MB written, too little to matter for the disk.
- In every run the Aspire dashboard made 17.7 to 19.9 GB of the writes in 407 s (about 2 million writes); PostgreSQL
  made about 0.4 GB. The dashboard keeps its telemetry in a SQLite database under `/tmp` in its container.
- So the audit's commits share the disk with a development tool. The dashboard's database is now in memory, with its
  newest 10,000 traces (about 150 MB for the decision path alone; the default of 100,000 traces would pass 1 GB). For
  the comparison, `gh workflow run load -f dashboard_on_disk=true` runs with the old setup.

**With the dashboard in memory (ten runs of 978c927, four of 46ae2a8 and the two quiet ones above, p99 in ms):**

| Runner | Dashboard | Runs | `decide` (25) | `uncached` (75) | `guardrails` (150) |
|---|---|---|---|---|---|
| Azure, NVMe | on disk | 2 | 17.6, 20.7 | 32.7, 41.2 | 97.8, 111.8 |
| Azure, NVMe | in memory | 5 | 12.9, 12.2, 7.8, **100.4**, **460.5** | 17.9, 17.2, 12.1, 17.1, **445.0** | 145.3, 116.5, 87.1, **180.5**, **283.6** |
| Azure, sda | on disk | 1 | **42.0** | **85.2** | **250.6** |
| Azure, sda | in memory | 3 | 14.3, 13.9, 12.0 | 18.9, 24.3, 16.9 | **157.1**, **281.2**, **245.7** |
| AWS, NVMe | on disk | 2 | 10.0, 9.9 | 16.0, 16.3 | 114.3, **155.3** |
| AWS, NVMe | in memory | 3 | 10.1, 9.8, 8.1 | 12.9, 14.9, 12.5 | 116.5, **157.5**, 125.8 |

- **The sda runners, which missed every time, now meet both decision targets.** On the same processor (AMD EPYC 7763)
  `decide` went from 42.0 to 13.9 and 12.0. In all, `decide` met its target in 9 of 11 in-memory runs and `uncached` in
  10 of 11. Disk writes fell from about 20 GB to 0.4 GB.
- The two misses were both on AMD EPYC 9V74 runners. In 51156726185 the disk was slow before the load began (commits
  alone: p99 272 ms, against 1 to 3 ms elsewhere), so that run says nothing about the gateway. In 51137932596 it was
  fine beforehand and commits then stalled for up to 200 ms: cause unknown.
- **Each content check against its own 150 ms** (the plan's target; read from the audit records of the measured
  decisions, as agents aren't told these times), p99 in the four runs of 46ae2a8:

  | Runner | injection | pii | secrets |
  |---|---|---|---|
  | Intel 8573C | 142.7 | 26.1 | 2.4 |
  | AMD EPYC 7763 | **267.0**, **233.6** | 37.9, 37.7 | 3.7, 3.5 |
  | AMD EPYC 9V74 (slow disk) | **184.3** | 33.3 | 2.9 |

- **The prompt-injection check** missed its target on the AMD runners. It runs a 740 MB model on the processor, which it
  shares with the rest of the stack (4 cores). Fixed as described next.

**Prompt injection: waiting threads no longer spin (a7bf80c, December 23, 2026).** ONNX Runtime keeps idle threads busy
by default. `Classifier__Spinning=false` is now the default. Load test, p99 in ms (target 150):

| Runner | injection before | injection now | whole decision before | now |
|---|---|---|---|---|
| AMD EPYC 7763 | **267.0**, **233.6**, **219.9** | 93.2 | **281.2**, **245.7**, **232.6** | 102.0 |
| AMD EPYC 9V74 | **184.3** | 66.3, 64.0, 84.6 | **283.6** | 114.9, 126.4, 92.7 |
| AMD EPYC 9V45 | not measured | 47.2 | 87.1 | 54.7 |

- `spikes/guardrails/injection_speed.py` compared settings on six runners beside simulated load: p99 83 to 151 ms with
  spinning, 47 to 73 ms without. Fewer than 4 threads was no better. Scores are identical.
- 8-bit versions: dynamic quantization loses injections in every variant tried. Block-wise 8-bit weights (`nbits8`) lose
  none and flag nothing new, for 2 to 21% off the p99 and 190 MB less. Not adopted: we would have to build and host
  our own copy of the model.
- **Azure runners with an AMD EPYC 9V74 and an NVMe disk:** in 3 of 4 runs the disk was slow before the load began
  (commits alone p99 58 to 272 ms, against 1 to 4 ms elsewhere), and the decision targets were missed. The same processor
  with an sda disk met them. Such a run says nothing about the gateway.
- **So such a run is now inconclusive, not failed.** When commits alone had a p99 over 25 ms before the load (the whole
  target of a cached decision), a missed p99 target is a warning on the run. Still a failure: over 1% errors, a content
  check over its own 150 ms, or a disk that turns slow only during the load, because the gateway could be the cause.

### Soak (30 minutes, 100 decisions a second, 180,001 decisions)

- **No growth:** decision-service replicas 357 → 361 MB and 326 → 334 MB, proxies +10–15 MB, Redis and OpenFGA flat;
  PostgreSQL grew with its cache (291 → 429 MB) as the audit table grew by 180,000 records.
- **No errors** in 180,001 decisions.
- **Latency:** p50 9.9 ms, p99 197 ms, max 512 ms: the SLO is **not met** over a soak on this laptop. A 10-minute
  rerun with per-minute figures (the load test now prints them for runs of 2 minutes and more) shows no drift: p99
  between 41 and 84 ms in every minute, from the first.
- **Rare stalls:** 5 of 60,000 calls in one run (and 1 in another) waited 30 s and failed as "unreachable". nginx
  logged nothing for them and the decision stream had no gap, so they most likely never reached the stack (Docker
  Desktop's port forwarding). Unconfirmed: the nightly run on Linux will show it if it is the gateway.

**On GitHub (4a2005e, December 25, 2026): latency is met, memory is not settled.** Three soaks with
`gh workflow run load -f soak=true`, cached decisions only, no errors in 540,002 decisions:

| Run | Runner | p50 | p99 (target 25) | p99 of the best and worst minute | max |
|---|---|---|---|---|---|
| 51859401879 | AMD EPYC 7763 | 3.9 | **9.7** | 8.7 to 12.1 | 49.6 |
| 51859405051 | AMD EPYC 7763 | 4.1 | **10.5** | 9.0 to 13.2 | 250.8 |
| 51859408441 | AMD EPYC 9V45 | 2.2 | **6.4** | 5.4 to 14.3 | 206.0 |

- **No drift in latency:** every minute of every run is under 25 ms, and the last ten are no slower than the first ten.
- **Memory still creeps up** (MB, change from a quarter of the way through to the end, about 22 minutes):

  | Container | Start of that period | Change |
  |---|---|---|
  | decision service, each replica | 237 to 270 | +14 to +32 |
  | STS | 58 to 61 | +11 to +15 |
  | HTTP and MCP proxies, no load in this test | 47 to 59 | +7 to +10 |
  | sample tools and agents, no load in this test | 40 to 49 | +3 to +6 |
  | Redis, OpenFGA, load balancer | 5 to 21 | 0 |

  Idle .NET services grow too, so it isn't only the decisions. The containers have no memory limit, so .NET may simply
  be in no hurry to collect; a slow leak would look the same over 30 minutes. The longer soaks below were run to tell
  them apart.
- PostgreSQL logged a wait of 3.6 and 4.5 s for the audit chain's lock on the two 7763 runners. No measured decision
  took over 251 ms, so it was outside the measured calls (the warm-up is the likely place; not checked).

**2.5 hours on GitHub (613511e, December 26, 2026): most services level off, the decision service does not.** Two soaks
of 900,001 cached decisions each, with no errors, one with `-f memory_limit=true` (`docker-compose.memory-limit.yml`).
MB at a quarter, half, three quarters and the end:

| Container | No limit (51878358760) | With a limit (51879502751) |
|---|---|---|
| decision service, replica 1 | 285, 296, 307, 314 | 293, 297, 310, **restarted** (limit 320) |
| decision service, replica 2 | 294, 304, 312, 311 | 288, 301, 313, **restarted** (limit 320) |
| STS | 79, 96, 97, 99 | 72, 86, 88, 88 (limit 96) |
| HTTP, MCP and A2A proxies, no load | 62–70, then 80–93 at three quarters and at the end | 57–66, then 71–76 at three quarters and at the end (limit 96) |
| sample tools and agents, no load | 45–53, rising to 63–69 | 44–50, ending at 47–53 (limit 96) |

- **STS, proxies and samples: no sign of a leak.** The STS and the proxies hardly move in the last quarter, and the
  samples grow by 2 to 4 MB with a limit against 12 to 18 without one: late garbage collection.
- **Decision service: open, treat it as a possible leak.** Both replicas climbed to about 310 MB under a limit of 320
  and then restarted once, about 125 and 129 minutes into the test. Running out of memory is the likely cause but not
  proven: Docker's flag says no (a restart may clear it), and the log from before the restart was not kept. It could
  also be a cache still filling, with the limit too tight for it. The load balancer sent the calls to the other replica.
- **Latency: the target was missed in both, on slow disks; not a clean measurement.** p99 286.9 and 302.4 ms, p50 4.4
  and 4.1. Both runs got an AMD EPYC 9V74 runner; commits alone took 75.6 and 16.9 ms at p99 before the load (0.5 to
  2.3 on the runners of the 30-minute soaks), and the disk was slow in 375 and 282 seconds of the test (0 to 8 there).
  The first run counts as inconclusive; the second fails, as its disk was under the 25 ms line before the load.
  It was slow from the first minutes and shows no steady drift.
- **Open: waits of 5 s.** In about 100 of 150 minutes without a limit, and 90 with one, the slowest call took over 4.5 s.
  The decision service's log (kept for the limited run only) shows calls to Redis timing out after 5 s, for the DPoP
  replay cache and the risk counters; both then carry on without Redis. Why Redis's answers came late: see below.

**2.5 hours, tracked (4370acb, December 26, 2026): latency met; native memory is what grows.** The same soak with a
limit and `scripts/pdp-diag.sh` (51961196952), on an EPYC 7763 runner with a healthy disk (commits alone p99 2.3 ms;
slow in 1 of 8914 s): 900,001 decisions, errors 0.0 %, p50 3.7 ms, **p99 12.2 ms**, target 25 ms, tracking included.

| Decision service, MB, minute 0 and 140 | Replica 1 | Replica 2 |
|---|---|---|
| malloc (native libraries), 31 pools each | 123, 180 | 125, 189 |
| .NET's heap | 26, 29 | 26, 27 |
| compiled code | 41, 57 | 35, 57 |

- **Memory: .NET's own objects do not leak.** After the first minutes nearly all growth is malloc, and it slows down:
  replica 1 was flat for its last 40 minutes, replica 2 grew about 10 MB in its last hour, ending at 307 MB in all
  (limit 320). That fits memory kept in many pools (glibc allows 8 per core) better than a steady leak; not proven.
  The next soak runs with 2 (`MALLOC_ARENA_MAX` in `docker-compose.memory-limit.yml`).
- **Restart: caused by the tracking.** Replica 1 ran out of memory (exit code 137) in minute 142, just as the tracking
  listed its heap; the kernel names .NET's EventPipe thread, which serves that tool. Long soaks no longer take these
  lists. The two restarts in the soak before had no tracking.
- **Waits of 5 s: the service waits on itself, not on Redis.** Two of 150 minutes were slow (slowest calls 8.0 and
  6.7 s), and each replica logged one Redis timeout, in those minutes. Nothing was outstanding at Redis, 10 threads
  were busy (minimum 4), 7 and 17 items were queued, and Redis ran no command over 5 ms. The DPoP replay check held a
  thread while it waited, so the reply could find none to be read on. It now waits without one. A wait of 5.0 s for the
  audit chain's lock suggests that a stalled replica also holds up the other. (Replica 2's timeout came within seconds
  of replica 1's restart, so the first is the cleaner example.)

**2.5 hours, both changes (4411f81, December 27, 2026): the decision service's memory is flat and the 5 s waits are gone.**
The same soak with 2 malloc pools and the new replay check (52037266508), on the same processor model with a healthy
disk (commits alone p99 2.6 ms): 900,001 decisions, errors 0.0 %, no restarts.

| | Before (51961196952) | Now |
|---|---|---|
| malloc, replica 1 and 2, minute 0 to 140, MB | 123 to 180, 125 to 189 | **104 to 104, 105 to 105** |
| whole container, replica 1 and 2, at the end, MB (limit 320) | restarted, 307 | **214, 220**, flat from a quarter of the way on |
| p50, p99, slowest call, ms | 3.7, 12.2, 8037.6 | 4.5, **10.9**, **120.1** |
| Redis timeouts, both replicas | 2 | **0** |
| longest wait for the audit chain's lock, ms | 4996 | 43 |

- **Memory:** a leak would have grown with 2 pools as well, so the growth was memory kept in many pools.
- **p50 is 0.8 ms higher.** Fewer pools can make threads wait for each other; it can also be the runner. One run doesn't
  tell. p99 is no worse.
- **Waits:** one run without them is good evidence, not proof: the run before had only two slow minutes.
- **Only the test has this setting.** Without `MALLOC_ARENA_MAX`, the decision service still grows as described above.
- STS and proxies grew 11 to 14 MB after the first quarter but at most 1 MB in the last. The Aspire dashboard grew 110 MB, still rising
  at the end: a development tool with no limit here, not part of the gateway.
- GitHub shows the run as failed: the tracking's report ended with an error code when its tools had logged no messages.
  Every target was met. Fixed.

### Guardrails (`load.scan`: secrets, PII and injection on a short text)

| Rate | Whole decision p99 | Errors |
|---|---|---|
| 5/s | 130.7 ms | 0 |
| 10/s | 131.2 ms | 0 |
| 20/s | 222.9 ms | 0 |

Per provider at 10 a second, from the audit records' `guardrails[].durationMs`: injection p50 61.5 / p99 83.0 ms,
PII 20.1 / 44.5 ms, secrets 0.2 / 1.0 ms. **Each provider is under 150 ms** at that rate. One classifier container
and one Presidio container saturate between 10 and 20 texts a second (at 16 unpaced workers, 24 a second with a p50 of
630 ms): scale them out for tier-2+ traffic above that. A first run with digits in the text had 10% `GUARDRAIL.PII`
denies (long numbers read as card or account numbers); the load text now uses letters.

### Disaster recovery drill

`scripts/dr.ps1 drill` on the same stack: backup of the four databases, OpenFGA (JSON), Redis and both key folders,
restore over the running stack, verify. **Passed in 163 s**: the audit chain verified with all 391,590 records of the
backup (plus 2 written at restart), the registry event chain verified, and all 17 tables held at least the backup's
rows. The demo then passed against the restored stack (216 of 216 checks).

**Found:** a full audit-chain check reads every record, about a minute per 400,000 here. It ran past nginx's 60 s
read timeout and was retried on the other replica; the audit admin paths now get 600 s and no retry. A chain this
long wants checkpoints (verify from the last signed checkpoint) rather than a full scan: a follow-up. (Since then the
check reads 1,000 records at a time instead of holding them all in memory; it still reads every one.)

### Fixed along the way

- nginx would not resend a POST when a stopped replica's address timed out (`non_idempotent`), and an upstream with
  `resolve` could lose a pending retry when it re-resolved: one decision in 20 failed with 504 while a replica was
  down. Replicas are now resolved per request and POSTs are retried once on a connection failure.
- Two replicas starting together deadlocked on the audit table's DDL (retried, but noisy): the schema step now takes an
  advisory lock. A replica crashed on shutdown (the audit sink was disposed twice): disposal is now idempotent.
- Redis down made every decision fail with `ENGINE.STAGE_ERROR` after a 5 s backlog wait (the revocation check): the
  check now fails closed for tier 2+ (`CONSENT.REVOCATIONS_UNAVAILABLE`) and is skipped for tiers 0–1, and Redis
  commands fail fast.
- The two replicas wrote two OpenFGA stores at first start (now the oldest wins) and two authorization models (still
  the case: each replica uses the model it wrote, which are identical; harmless, but a candidate for the same fix).
