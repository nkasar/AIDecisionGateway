# 0011 — Output guardrails run in the proxies; the PDP decides which apply

Status: Accepted with a change (see the P3.4 addendum) · December 2026

## Context
Phase 3 checks tool results before they reach the agent: validate against the tool's output schema, cap the size, mask PII beyond the agent's clearance, and scan for instructions (doc 07). The result exists only at the enforcement point (the HTTP, MCP and later A2A proxies). The PDP has the policy, the registry and the audit chain.

## Decision
The checks run **in the proxies**. The PDP's decision lists the output obligations for the call (`output: [schema, sizeCap, maskPii, scanInstructions]`), and the proxy reports what it did in a follow-up audit event linked by `decisionId`. Results never travel to the PDP.

## Consequences
- One decision and one audit record per call; no second round trip for the result.
- The proxies share an output-guardrail library (in `DecisionGateway.Enforcement.Core`) and need network access to the guardrail providers (Presidio, the injection classifier).
- For tier 2+, when a required check can't run, the proxy withholds the result and returns a refusal; tier 0–1 fail open and count it.
- A proxy that skips the obligations would go unnoticed by the PDP. The audit event closes that gap: a decision with obligations and no matching proxy event is an alert in P3.6.

## Addendum (P3.4): the proxies enforce, the decision service checks

Built differently from the decision above. The PDP still decides which output obligations apply (`output.maxBytes`,
`output.validate`, `output.redact`, `output.scan`), and the proxies still enforce them, but the checks themselves run
in the decision service: the proxy caps the result at `output.maxBytes`, then posts it to
`POST /v1/decisions/{id}/output` (agent token plus the enforcement point's own token) and hands the agent what comes
back, or a refusal.

Why:
- **One implementation.** The checks are the same guardrail providers the Guardrails stage runs on arguments, with the
  same time budgets, fail modes, metrics and audit shape. In the proxies they would be a second copy, in two (later
  three) processes.
- **Fewer things reach the ML services.** Only the decision service talks to Presidio and the injection classifier.
- **The taint has to reach the decision service anyway.** The run ledger is read by policy; the check that finds
  instructions writes it in the same place.
- **The gap in the original "Consequences" closes by construction.** Every check is an audit record (`kind: output`,
  `outputOf: <decisionId>`), written by the decision service, not reported by the proxy afterwards.

Costs:
- **Results travel to the decision service.** It is inside the same trust boundary and keeps only a hash of the
  result and the findings (places and kinds, never text); nothing is logged.
- **A second round trip** for calls with output obligations only (about 10-150 ms in compose, most of it Presidio and
  the classifier). Calls without output guardrails are unchanged.
- **The decision service becomes a dependency of the response path.** When it can't be reached, tier-2+ results are
  withheld (`output_unavailable`); tiers 0-1 pass, logged.

Masking is done by the decision service from the analyzer's spans (`<CREDIT_CARD>`), not by Presidio's anonymizer: one
service fewer, and spans across JSON strings stay where they are. Which entities are masked follows the agent's
`maxClassification`: card numbers, government ids, bank accounts and crypto addresses are Restricted, other entities
Confidential (`OutputObligations.ClassOf`).

