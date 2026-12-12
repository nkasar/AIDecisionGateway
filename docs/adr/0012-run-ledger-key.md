# 0012 — The run ledger is keyed by run id and by agent + user for 30 minutes

Status: Proposed · December 2026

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
