# 0005 — Notifications: portal inbox and email

Status: Accepted · December 2026

## Decision
Approvers are notified in the admin portal inbox and by email. Compose runs **Mailpit** as the mail server, so email works offline and in CI. Delivery goes through an `INotifier` interface so that Teams and Slack can be added later.

## Consequences
- No external accounts or secrets needed to demo approvals.
- Teams and Slack are out of scope for Phase 2.
