# 0008 — The proxy latency load test stays deferred

Status: Superseded · December 2026 — the load test ran in P3.0; see [docs/perf](../perf/README.md)

## Context
Phase 1 set a target: the gateway adds under 25 ms at p99 with a warm cache. The `gateway.enforcement.overhead` histogram records it, but the load test (P1.9) was cancelled. Phase 2 adds the Approval, Budget and Policy stages to every decision.

## Decision
Phase 2 goes ahead without a load test. The histogram stays, and the Aspire dashboard shows it.

## Consequences
- A regression past the target may go unnoticed.
- Revisit before P2.7 (policy engine) or before any production pilot, whichever comes first.
