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
