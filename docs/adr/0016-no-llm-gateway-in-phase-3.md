# 0016 — No LLM gateway in Phase 3

Status: Proposed · December 2026

## Context
Doc 07 §7 and doc 11 decision 9 ask whether the gateway should also sit between agents and their models (an "AI gateway": prompts and completions), not only between agents and tools.

## Decision
Not in Phase 3. The gateway stays on tool calls, where it makes the decision. Where an organisation already runs an AI gateway, the two are correlated by the W3C `traceId` the SDK already propagates.

## Consequences
- Phase 3 effort goes to guardrails on tool arguments and results, which covers the actions that cause harm.
- Prompt-level controls (model allow-lists, prompt logging) stay with the AI gateway or the agent platform.
- Revisit in Phase 4, with the taint ledger (0012) as the natural place to record what a model was shown.
