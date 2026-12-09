# Architecture Decision Records

One file per decision: context, decision, consequences. A superseded record stays, marked with the record that replaces it.

| # | Decision | Status |
|---|---|---|
| [0001](0001-phase-2-on-the-mcp-proxy.md) | Phase 2 features are built for the MCP proxy only | Accepted |
| [0002](0002-policy-engine-cedar.md) | Contextual policy engine: Cedar, integration path chosen by a spike | Accepted (integration open) |
| [0003](0003-approval-workflow-postgres.md) | Approval workflow: a Postgres state machine, no workflow engine | Accepted |
| [0004](0004-approval-grant-signer.md) | The approval service signs approval grants with its own key | Accepted |
| [0005](0005-approval-notifications.md) | Notifications: portal inbox and email (Mailpit in compose) | Accepted |
| [0006](0006-one-admin-portal.md) | One admin portal; the Consent Center is a route in it | Accepted |
| [0007](0007-ciba-mock-authenticator.md) | CIBA through Keycloak with a mock authenticator in compose | Accepted |
| [0008](0008-latency-load-test-deferred.md) | The proxy latency load test (P1.9) stays deferred | Accepted |
