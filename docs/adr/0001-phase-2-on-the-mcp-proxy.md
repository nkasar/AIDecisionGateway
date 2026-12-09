# 0001 — Phase 2 features are built for the MCP proxy only

Status: Accepted · December 2026

## Context
The gateway has two enforcement points. The YARP proxy fronts HTTP tools (`invoices.get`, tier 1; `tickets.create`, tier 2). The MCP proxy fronts MCP tools, including the tier-3 tools Phase 2 targets (`payments.pay`, `email.send`). Building every Phase 2 feature (approval resume, step-up, budgets, DPoP) twice would double the work and the test matrix, and agents are moving to MCP.

## Decision
Approval resume, step-up and CIBA challenges, budget refusals and DPoP are implemented and tested at the **MCP proxy** only. The YARP proxy is frozen as built in Phase 1: it keeps enforcing decisions, but gets no new Phase 2 features.

Features that live in the decision service (the Approval, Policy and Budget stages) apply to every call, whichever proxy sent it. The YARP proxy therefore keeps working, with one limit: when a decision needs something only the MCP proxy can carry out, YARP refuses the call (fail closed, as it does today for `RequireApproval`).

## Consequences
- One enforcement point to extend, test and demo in Phase 2.
- An HTTP tool that needs approvals or step-up must be offered as an MCP tool first (a thin MCP server in front of it).
- Revisit when an HTTP-only tool needs a Phase 2 feature.
