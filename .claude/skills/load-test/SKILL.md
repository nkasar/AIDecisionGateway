---
name: load-test
description: Load-test the running Decision Gateway (decisions, the HTTP proxy's enforcement path, tools/visible) with the .NET load test in tests/DecisionGateway.LoadTests, and report latency percentiles against the 25 ms p99 target. Use when asked to load test, measure latency or throughput, check the p99 target, or compare performance before and after a change.
---

# Load-test the gateway

`tests/DecisionGateway.LoadTests` is a console app that acts as an agent through the SDK. It gets report-bot's DPoP-bound token from the STS, signs a proof for every request, and measures what the agent sees.

| Scenario | What it measures | Pace |
|---|---|---|
| `decide` | one permitted decision (`POST /v1/decisions`, invoices.get): the gateway's own per-call overhead | under the tool's rate limit (default 4/s) |
| `proxy` | the HTTP proxy's enforcement path: proof check, decision and refusal (unique invoice ids → 403; the tool isn't called) | under the tool's rate limit (default 4/s) |
| `visible` | `GET /v1/tools/visible`: OpenFGA and the registry, no limits | as fast as the workers go (`--rate` to cap) |

**It stays under the gateway's own protections.** Tool calls from one agent are paced under invoices.get's rate limit (300 a minute), and each call has unique arguments so loop detection (the same call over 20 times a minute) never counts it. The test also waits 60 s between rate-limited scenarios. So `decide` and `proxy` measure latency at a realistic per-agent load, not maximum throughput. Don't switch off or raise limits to get more throughput: that is a design decision for the user.

## Run it

1. Make sure Docker is running (`docker info`) and the stack is up and current. After code changes, run `docker compose build` first.
   `docker compose up -d --wait`
2. Build in Release:
   `dotnet build -c Release tests/DecisionGateway.LoadTests`
3. Run. For a p99 you can rely on, a rate-limited scenario needs about 1,000 samples, so 300 s at 4/s:
   ```
   dotnet run -c Release --no-build --project tests/DecisionGateway.LoadTests -- --duration 300 --warmup 10
   ```
   Quicker checks:
   - `--scenarios visible --duration 30 --concurrency 16`
   - `--scenarios decide --duration 60` (the tool warns that the p99 rests on too few samples)
4. Options: `--help`.
   - `--target decide=25,visible=10` sets p99 targets in ms; `none` sets none. The default is `decide=25`, Phase 1's exit criterion 6.
   - `--tool-rate`, `--concurrency` and `--out DIR` set the pace, the workers and where the JSON goes (default `TestResults/load`, git-ignored).

Exit code: `0` means every target was met; `1` means a p99 target was missed or over 1% of requests failed; `2` means the test couldn't start (stack down, bad options).

## Read the results

- The table shows requests, req/s, the error rate, and p50, p90, p95, p99 and max in ms, measured by the client.
- **Errors:**
  - `BUDGET.RATE` or HTTP 429 means `--tool-rate` is too high, or another client (the demo, the sample agent) used report-bot in the same minute.
  - `LOOP.REPEATED` means arguments repeated.
  - `DPOP.*` or 401 means the token or proof setup is wrong. That's a defect: use the fix-defect skill.
- **The gateway's own share** is the server-side `gateway.enforcement.overhead` histogram. Open the Aspire dashboard (http://localhost:18888), go to Metrics, pick a proxy, then `gateway.enforcement.overhead`. Compare its p99 with the client's.
- **Caveats:**
  - compose on a laptop isn't production hardware;
  - the first run after a restart includes cold caches, hence the warm-up;
  - the in-memory audit and limit stores behave differently from `docker-compose.durable.yml` (PostgreSQL and Redis), so say which stack you ran.

## Report

Give the user:
- the table;
- which stack and which commit (`git log --oneline -1`);
- the options used;
- the JSON path;
- whether each target was met.

When comparing before and after a change, run both with the same options on the same machine, one after the other, and compare p50 and p99. Report the numbers and differences without hedging, and say when a sample was too small to conclude anything.
