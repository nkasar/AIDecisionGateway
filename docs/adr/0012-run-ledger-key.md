# 0012 — The run ledger is keyed by run id and by agent + user for 30 minutes

Status: Accepted · December 2026 (a minimal ledger built in P3.4; P3.3 adds what a run has read)

## Context
P3.3 records what a run has read: whether it saw untrusted content (`outputTrust: untrusted` tools, or instructions found by the output scan) and the highest data classification seen. Policy then asks for approval before egress or irreversible calls. Run ids come from the agent, so a manipulated agent could start a "new run" and lose the taint.

## Decision
The proxies write the ledger to Redis under two keys:

- `ledger:run:{agent}:{subject}:{runId}`, kept for the run's lifetime (24 hours at most);
- `ledger:window:{agent}:{subject}`, kept for a sliding **30 minutes** after the last untrusted read.

A call is tainted if either key says so. Only the proxies write the ledger; the SDK may add "tainted", never remove it.

## Consequences
- Starting a new run doesn't shed taint for 30 minutes.
- An agent that serves many users keeps one window per user, so one user's poisoned email doesn't hold up another user's work.
- More approvals for the same user within the window. P3.3 reports the approval rate caused by taint so the window and `outputTrust` labels can be tuned.
- Tenancy (0014) adds the tenant to both keys.

## Addendum (P3.4)

The ledger arrived with output guardrails, before the rest of P3.3: it holds only taint, written when the output check
finds text that looks like instructions in a result (the source is the tool's id). As built:

- Keys `dg:ledger:run:{tenant}:{agent}:{user|-}:{runId}` (24 h) and `dg:ledger:window:{tenant}:{agent}:{user|-}`
  (30 min, sliding); a call is tainted if either holds a source. The user is in the run key too, so two users' runs
  with the same id don't share taint. `Gateway:RunLedger:Provider` = `InMemory` (default) | `Redis` (durable compose
  and the AppHost).
- The decision service writes it (ADR 0011 addendum: the output check runs there), not the proxies.
- Policy reads it: `context.run = { tainted, sources }`, present only when tainted, so recorded decisions replay
  unchanged. The starter policy `tainted-run` asks for approval for any call with a side effect.
- A ledger that can't be read counts as tainted; taint that can't be written withholds the result.
- The HTTP proxy now passes `Gateway-Run` on, as the MCP proxy did; calls without it fall back to the token's
  `task_id`, then to the window only.

