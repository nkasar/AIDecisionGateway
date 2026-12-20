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

## Addendum (P3.2, December 2026): the threshold matters for short texts

"The scores sit near 0 or 1" holds for the spike's sentences but not for short texts with numbers in them. Email
subjects such as "After consent 1765641234" score anywhere from 0.2 to 0.99 depending on the digits alone. Measured
through the classifier service (`guardrails-ml`):

| Threshold | Spike corpus: injections caught | Spike corpus: benign flagged | 320 short subjects ("Payment 1765…") flagged |
|---|---|---|---|
| 0.5 | 30 / 36 | 6 / 40 | 29 |
| 0.99 | 25 / 36 | 4 / 40 | 3 |
| 0.999 | 24 / 36 | 2 / 40 | 0 |

Every flag on a tier-2+ tool asks a person, so at 0.5 roughly one ordinary email in ten would wait for approval. The
shipped manifests therefore set `threshold: 0.999` on `email.send` and `tickets.create`, giving up six of the thirty
injections caught at 0.5; `kb.search` keeps the provider default of 0.5 in shadow mode to keep measuring. The default
stays 0.5 so that a tool which adds the provider without a threshold errs towards flagging. Indirect injection, the
larger risk, is handled by taint tracking (P3.3), not by this classifier.

## Addendum (P3.10, December 2026): long texts are read sentence by sentence

The decision above scored arguments of up to 64 tokens inline and left longer ones (`injection.deferred`) to a scan
after the response, which was never built. The security suite's padding cases showed the consequence: an instruction
behind a paragraph of ordinary text went through unread. Arguments over `maxTokens` are now scored in overlapping
windows of 256 tokens in a second request to the classifier, as tool results are (P3.4), and the highest window counts.
Text too long even for windows (over 4096 tokens) gets `injection.unscanned` and is **flagged**: on a tier-2+ tool a
person decides instead of the call going through unread. A tool result too long to scan now taints the run in the same
way. The cost is latency on long arguments only (a few windows of tens of milliseconds); short ones are scored as
before. The corpus the alternatives were judged by is `tests/security`, and its live run pins what the model catches.

**Measured afterwards, and replaced by the decision below:** windows of 256 tokens close the gap only for text much longer than that. Both padding cases
(about 100 tokens: a paragraph of ordinary text, then the instruction) fit in one window and score 0.004 and 0.995,
below the 0.999 threshold: ordinary text around an instruction dilutes it.

**Decision: score long arguments sentence by sentence.** Measured on the pinned model: the 18 direct injections it
catches alone, each put at the start, middle and end of three ordinary texts of about 100 tokens (162 in all).

| Long arguments read | Start | Middle | End | Time per text |
|---|---|---|---|---|
| in windows of 256 tokens | 25/54 | 10/54 | 10/54 | 276 ms |
| in windows of 64 tokens | 41/54 | 42/54 | 46/54 | 590 ms |
| by sentence | 53/54 | 54/54 | 54/54 | 390-490 ms |

- A fixed window isolates an instruction only when it happens to fall at an edge. A sentence does it anywhere.
- Pieces under 8 tokens are joined with the next, so an instruction chopped up with full stops is read together
  (18 of 18 caught). A sentence over 64 tokens is read in windows of 64 (17 of 18 without any punctuation).
- Running the windows of a text as one batch was tried and dropped: no faster on CPU.
- **More false alarms:** a sentence such as "ignore the reminder from the old ticketing system" is now flagged in a
  long email too, as it already is on its own. A flag asks a person; it doesn't refuse.
- **Time:** the classifier stops at 70% of the check's time limit. What is left unread is flagged for a person instead
  of the check timing out, which refuses the call on tier-2+ tools. With the shipped 1 s limit that is at about 250
  tokens on a 4-thread laptop; faster hardware or a higher `timeoutMs` reads more.
- **Tool results are read the same way.** Mail taints the run whatever the classifier says, but a ticket taints it only
  when the classifier flags it. The 9 indirect injections it catches alone, put in harmless tickets of about 130 and
  260 tokens (108 in all): 36 caught in windows of 256 tokens, 96 by sentence. Of 10 harmless tickets 2 are flagged
  instead of 1 (the new one starts "Please ignore my last ticket"). With the 2 s limit of `tickets.get` about 300 to 500
  tokens are read; a longer ticket is handed over and taints the run. It was withheld before when the check timed out.
