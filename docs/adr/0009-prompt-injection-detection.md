# 0009 — Prompt-injection detection: an offline classifier that only flags, never blocks

Status: Proposed · December 2026

## Context
Phase 3 checks free-text tool arguments and tool results for prompt injection. Compose and CI run offline, so an offline option is needed either way; the plan's question was whether it is good enough on its own. The P3.0 spike (`spikes/guardrails/README.md`) ran `protectai/deberta-v3-base-prompt-injection-v2` (ONNX, in process) on 76 hand-written texts:

- it caught 30 of 36 injections (83%) and flagged 6 of 40 benign texts (15%), mostly ordinary business wording such as "please ignore the previous invoice";
- with 4 threads, p99 was 79 ms for a short argument, 246 ms for an email and 1.6 s for a 512-token document, against a 150 ms budget per provider;
- int8 quantization made it fast and useless (3% recall).

Azure Prompt Shields was not measured: no Azure resource was available.

## Decision
- The offline classifier is the default provider, in **Flag** mode only. A flag is a fact for Cedar (`context.guardrails.injection`); for tier 2+ tools policy sends the call to approval with the reason. It never blocks on its own.
- **Inline** only for short free-text arguments (up to 64 tokens). Longer arguments and all tool results are scanned **after** the response is returned: a hit taints the run (0012), so the next egress or irreversible call needs approval. Taint and approvals, not detection, are the control that has to hold.
- **Prompt Shields** is an optional adapter behind the same provider interface, measured on the same corpus before anyone enables it.
- The model file is not committed: it is downloaded at build time into the image, pinned by its SHA-256.

## Consequences
- No call is blocked by a 15% false-positive classifier; the cost of a false positive is an approval, not a failure.
- An injection in a long email isn't stopped on the call that reads it. It is caught when the agent tries to act on it, which is the call that does harm.
- The PDP image grows by about 0.75 GB and the process by about 0.9 GB of memory. Running the classifier as its own container instead is an option if the PDP's memory becomes a problem.
- The corpus is small. P3.10 grows it from red-team findings and runs it in CI, so a model change shows its effect.
