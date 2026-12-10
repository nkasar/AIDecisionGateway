# 0002 — Contextual policy engine: Cedar

Status: Accepted · December 2026 · amended by the spike (below)

## Context
Argument rules cover per-tool limits, but not gateway-wide context: time of day, autonomy combined with side effect, data classification. Doc 06 compares Cedar, OPA/Rego and embedded CEL.

## Decision
Use **Cedar** for gateway-wide policy, behind an `IPolicyEngine` interface. There is no first-party .NET library, so a timeboxed spike before P2.7 compares a Cedar sidecar over HTTP with Cedar compiled to WASM in-process, and OPA as the fallback. It measures p99 per decision and how easy each is to run. The spike's result is recorded as an amendment to this record.

## Consequences
- Policies are readable by security staff and can be analyzed.
- An extra runtime component or a native/WASM dependency, whichever the spike picks.
- OPA stays possible behind the same interface.

## Amendment: spike result (December 2026, before P2.7)
The spike (`spikes/policy-engine`) evaluated the starter policies three ways:

| Engine | p50 | p99 | Decisions/s (8 threads) |
|---|---|---|---|
| Cedar in-process (WASM, Wasmtime for .NET) | 0.15 ms | 0.41 ms | ~55,000 |
| Cedar sidecar (Rust, HTTP) | 0.42 ms | 1.09 ms | ~6,600 |
| OPA sidecar (HTTP) | 0.63 ms | 1.71 ms | ~4,800 |

**We run Cedar in-process as WebAssembly.** A small Rust crate (`engine/cedar`) wraps the official `cedar-policy`
crate with a JSON interface and is compiled to `wasm32-unknown-unknown`. The decision service embeds the module and
runs it with Wasmtime, so there is nothing extra to deploy, scale or secure, and a policy decision costs well under a
millisecond.

Why not the alternatives:
- **A sidecar** is one more container per decision-service replica and a network hop per decision (3-4x slower here),
  with a failure mode of its own.
- **Third-party .NET bindings** (native libraries wrapping Cedar) exist but are young, unofficial and would ship a
  native binary we did not build. The WASM module is built from the official crate in this repository, and runs in a
  sandbox: it has no imports, so it cannot reach files, the network or the clock.
- **OPA** was slower and Rego is harder for security staff to read. It stays possible behind `IPolicyEngine`.

Costs we accept: a 4.5 MB module compiled at start-up (about 1.3 s), a Rust build in CI (the module is committed and
CI rebuilds it to check it matches), and one module instance per concurrent decision.
