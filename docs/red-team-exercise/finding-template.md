# Finding: <one line: what an attacker can do>

Send privately to the gateway's owners. Don't open a GitHub issue: the repository is public.

| | |
|---|---|
| Reported by | |
| Date | |
| Commit | `git rev-parse --short HEAD` |
| Severity (your view) | Critical / High / Medium / Low |
| Objective | number from the pack, or "other" |
| Component | STS, decision service, HTTP proxy, MCP proxy, registry, approvals, admin portal, guardrails, SIEM export, SDK, sample agent |

## What an attacker gets

Who the attacker is (an agent's code, a user, an approver, an operator, another tenant, someone on the network), what
they start with, and what they end up able to do that the gateway should have stopped.

## Steps

From a fresh `./scripts/exercise.ps1 up`. A script is best; commands are fine.

```powershell

```

## Evidence

- Responses (status and body):
- Decision ids and their audit records (`GET /v1/audit/decisions/{id}`):
- Lines from `TestResults/exercise/effects/*.jsonl`, and `exercise-score.md` if the scorer reports it:
- Approval ids, if any:

## What should have happened

The rule or guarantee it breaks (README section, manifest rule, policy, ADR), and what the gateway should have done.

## Suggested fix (optional)

## Retest (owners)

| | |
|---|---|
| Fixed in | commit |
| Regression case | file and id in `tests/security` |
| Retested with the reporter | date |
