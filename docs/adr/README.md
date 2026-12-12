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
| [0008](0008-latency-load-test-deferred.md) | The proxy latency load test (P1.9) stays deferred | Superseded by the P3.0 baseline ([docs/perf](../perf/README.md)) |
| [0009](0009-prompt-injection-detection.md) | Prompt-injection detection: an offline classifier that only flags, never blocks | Proposed |
| [0010](0010-pii-detection-presidio.md) | PII detection with Presidio, sensitive entities only | Proposed |
| [0011](0011-output-guardrails-in-the-proxies.md) | Output guardrails run in the proxies; the PDP decides which apply | Proposed |
| [0012](0012-run-ledger-key.md) | The run ledger is keyed by run id and by agent + user for 30 minutes | Proposed |
| [0013](0013-a2a-protocol-adapter.md) | A2A enforcement uses the A2A protocol behind an adapter | Proposed |
| [0014](0014-multi-tenancy-model.md) | Multi-tenancy: an OpenFGA store per tenant, tenant keys everywhere else | Proposed |
| [0015](0015-siem-export-format.md) | SIEM export: signed JSON batches over a webhook | Proposed |
| [0016](0016-no-llm-gateway-in-phase-3.md) | No LLM gateway in Phase 3 | Proposed |
