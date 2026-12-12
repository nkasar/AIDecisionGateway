# 0011 — Output guardrails run in the proxies; the PDP decides which apply

Status: Proposed · December 2026

## Context
Phase 3 checks tool results before they reach the agent: validate against the tool's output schema, cap the size, mask PII beyond the agent's clearance, and scan for instructions (doc 07). The result exists only at the enforcement point (the HTTP, MCP and later A2A proxies). The PDP has the policy, the registry and the audit chain.

## Decision
The checks run **in the proxies**. The PDP's decision lists the output obligations for the call (`output: [schema, sizeCap, maskPii, scanInstructions]`), and the proxy reports what it did in a follow-up audit event linked by `decisionId`. Results never travel to the PDP.

## Consequences
- One decision and one audit record per call; no second round trip for the result.
- The proxies share an output-guardrail library (in `DecisionGateway.Enforcement.Core`) and need network access to the guardrail providers (Presidio, the injection classifier).
- For tier 2+, when a required check can't run, the proxy withholds the result and returns a refusal; tier 0–1 fail open and count it.
- A proxy that skips the obligations would go unnoticed by the PDP. The audit event closes that gap: a decision with obligations and no matching proxy event is an alert in P3.6.
