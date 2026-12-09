# 0002 — Contextual policy engine: Cedar

Status: Accepted (integration path open until the P2.0 spike) · December 2026

## Context
Argument rules cover per-tool limits, but not gateway-wide context: time of day, autonomy combined with side effect, data classification. Doc 06 compares Cedar, OPA/Rego and embedded CEL.

## Decision
Use **Cedar** for gateway-wide policy, behind an `IPolicyEngine` interface. There is no first-party .NET library, so a timeboxed spike before P2.7 compares a Cedar sidecar over HTTP with Cedar compiled to WASM in-process, and OPA as the fallback. It measures p99 per decision and how easy each is to run. The spike's result is recorded as an amendment to this record.

## Consequences
- Policies are readable by security staff and can be analyzed.
- An extra runtime component or a native/WASM dependency, whichever the spike picks.
- OPA stays possible behind the same interface.
