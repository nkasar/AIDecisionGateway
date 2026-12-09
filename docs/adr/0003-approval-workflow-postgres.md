# 0003 — Approval workflow: a Postgres state machine

Status: Accepted · December 2026

## Context
Approvals wait minutes to hours and have few transitions: Pending, then Approved, Rejected, Expired or Cancelled, then Used. Doc 11 listed Temporal, DurableTask and MassTransit sagas as options.

## Decision
The approval service keeps requests in its own Postgres database (`approvaldb`) as a state machine, with a background job that expires stale requests. Every transition is appended to a hash-chained event log, as in the registry service. No workflow engine.

## Consequences
- No workflow cluster to run in compose, CI or production.
- Escalation chains, quorum and delegation of approval would need hand-written timers. Revisit this record when they are planned (Phase 3).
