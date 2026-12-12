# 0013 — A2A enforcement uses the A2A protocol behind an adapter

Status: Proposed · December 2026

## Context
P3.5 adds an enforcement point for agents calling agents. The A2A protocol (JSON-RPC over HTTP, agent cards) is the most adopted option, but it is still changing (doc 11 §5).

## Decision
The A2A proxy speaks **A2A JSON-RPC** (`message/send`, `message/stream`, `tasks/get`) through an adapter that maps each message to the gateway's existing decision request: the caller as the actor, the callee agent as the "tool", the task as the arguments. The PDP, the STS and the audit chain don't know about A2A.

## Consequences
- A new A2A version, or another protocol, means a new adapter, not a new decision path.
- Agent cards are pinned in the registry like tool manifests; a changed card needs re-approval.
- Streaming responses go through the output guardrails (0011) chunk by chunk, which limits what the instruction scan can see. Accepted for Phase 3; revisit if streaming becomes common.
