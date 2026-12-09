# 0004 — The approval service signs approval grants with its own key

Status: Accepted · December 2026

## Context
An approved call is resumed with a signed approval grant bound to `{approvalId, tool, argumentsHash, sub, act, exp, jti}`. Either the STS or the approval service could sign it.

## Decision
The approval service signs grants with **its own key** and publishes it as JWKS. The decision service trusts that key for approval grants only, and the STS keys for tokens only.

## Consequences
- A compromised STS can't forge approvals, and a compromised approval service can't mint tokens.
- One more key to persist and rotate. It uses the same PEM-in-a-volume approach as the STS until Key Vault.
