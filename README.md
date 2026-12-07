# Decision Gateway — Phase 0 walking skeleton (.NET 10)

The thinnest end-to-end slice of the plan in `..\Plan`:

```
user sign-in ─► Gateway STS ─► token exchange (sub = user, act = agent)
                                    │
agent ── POST /v1/decisions + Bearer token ──► Decision service (PDP)
                                                 ├─ kill switch            (in-memory | Redis)
                                                 ├─ request validation     (tool registry)
                                                 ├─ principal              (agent registry, tier, autonomy)
                                                 ├─ scopes                 (token)
                                                 ├─ relationships          (OpenFGA BatchCheck + HybridCache)
                                                 ├─ argument rules         (tool manifest)
                                                 └─ hash-chained audit     (in-memory | PostgreSQL)
```

It returns `Permit`, `PermitWithObligations`, `RequireApproval` or `Deny`, with reason codes and per-stage timings.

## Quick start (containers, everything in memory)

Needs Docker Desktop.

```powershell
docker compose up --build -d
./scripts/demo.ps1
```

The demo signs 3 users in to Keycloak, exchanges their tokens for 3 agents, runs 26 scenarios across 6 tools (including shadow mode, a batch, and a call through an enforcement point), turns the kill switch on and off, and checks the audit chain. Expected last line: `All 26 scenarios returned the expected decision.`

| Service | URL on your machine |
|---|---|
| Decision service (PDP) | http://localhost:5200 (OpenAPI: `/openapi/v1.json`) |
| Gateway STS | http://localhost:5100 |
| Keycloak (users alice/bob/carol, passwords `dev-only-<name>`; admin console `admin` / `dev-only-admin`) | http://localhost:8081 |
| OpenFGA HTTP API | http://localhost:18080 |

Stop with `docker compose down`.

## Durable mode (PostgreSQL + Redis)

```powershell
docker compose -f docker-compose.yml -f docker-compose.durable.yml up --build -d
./scripts/demo.ps1
docker compose -f docker-compose.yml -f docker-compose.durable.yml down      # add -v to delete the data volume
```

This keeps audit records and OpenFGA data in PostgreSQL, stores the kill switch in Redis, and uses Redis as the second-level cache.

## Storage and caching options

| Setting (env var form) | Values | Default |
|---|---|---|
| `Gateway__Audit__Provider` | `InMemory` (bounded, lost on restart) · `Postgres` (needs `ConnectionStrings__auditdb`) | `InMemory` |
| `Gateway__KillSwitch__Provider` | `InMemory` (single node) · `Redis` (cluster-wide, needs `ConnectionStrings__redis`) | `InMemory` |
| `ConnectionStrings__redis` | When set, Redis also becomes HybridCache's L2 | unset |
| `Gateway__OpenFga__CacheSeconds` | TTL for cached FGA results | `30` |
| `Gateway__KillSwitch__CacheSeconds` | How long a node reuses its Redis kill-switch snapshot | `1` |

What is cached, and what never is:
- **Cached:** FGA results for tier 0–1 tools whose checks carry no time-dependent context, keyed by store, model and check. A new model starts a fresh cache. Flush with `POST /v1/admin/cache/flush`.
- **Never cached:** consent checks (they depend on the current time), checks with amount conditions, all tier 2–3 checks (run at higher consistency), and errors.
- The agent/tool registry is loaded once into frozen in-memory dictionaries, so it needs no cache.
- The kill switch keeps a 1-second snapshot per node. If Redis goes down, it uses the last known state.

## Run without containers (Aspire)

```powershell
dotnet run --project src/DecisionGateway.AppHost                    # in memory
dotnet run --project src/DecisionGateway.AppHost -- --Durable=true  # PostgreSQL + Redis
```

OpenFGA (plus PostgreSQL and Redis in durable mode) still runs as containers. The Aspire dashboard shows traces, logs and metrics.

## Tests

```powershell
dotnet test --project tests/DecisionGateway.Decision.Engine.Tests
```

36 tests cover each stage, the deny/approval combining order, fail-closed behaviour, A2A attenuation, the audit chain and tamper detection, the FGA cache, and the STS (token exchange, trusted Keycloak tokens, persisted keys, downstream tool tokens).

## Test data: 3 agents, 6 tools

| Agent | Mode | Tier | Tools granted |
|---|---|---|---|
| `invoice-assistant` | delegated | 3 | invoices.get, payments.pay, email.send |
| `support-copilot` | delegated | 2 | kb.search, tickets.create, invoices.get |
| `report-bot` | autonomous | 1 | kb.search, invoices.get |

| Tool | Tier | Rules |
|---|---|---|
| `kb.search` | 0 | — |
| `invoices.get` | 1 | `can_read` on the invoice |
| `tickets.create` | 2 | `can_create_ticket` on the queue; queue must be support or finance |
| `payments.pay` | 3 | `can_pay` on the invoice, up to the approver's limit; approval over 1,000; hard maximum 25,000 |
| `email.send` | 3 | approval for recipients outside contoso.com |
| `analytics.query` | 1 | **shadow mode**: no grants yet, so every call would be denied; calls go through and the audit records `shadowDecision: Deny` |

Users: **alice** (finance; payment limit 5,000 on INV-42), **bob** (support), **carol** (her consent to support-copilot has expired).

Change them in `policies/manifests/*.json` (registry) and `policies/fga/tuples.json` (relationships). Keep `policies/fga/model.fga` and `model.json` in step.

## Calling it yourself

```powershell
$user  = (irm -Method Post http://localhost:8081/realms/gateway/protocol/openid-connect/token -Body @{
  grant_type='password'; client_id='demo-cli'; username='alice'; password='dev-only-alice' }).access_token   # dev-only password grant
$agent = (irm -Method Post http://localhost:5100/connect/token -ContentType application/x-www-form-urlencoded -Body @{
  grant_type='urn:ietf:params:oauth:grant-type:token-exchange'; client_id='invoice-assistant'
  client_secret='dev-only-invoice-assistant-secret'; subject_token=$user
  subject_token_type='urn:ietf:params:oauth:token-type:access_token' }).access_token
irm -Method Post http://localhost:5200/v1/decisions -Headers @{Authorization="Bearer $agent"} -ContentType application/json `
  -Body '{"tool":"payments.pay","arguments":{"invoiceId":"INV-42","amount":1200,"currency":"USD"}}'
```

More decision API:
- `POST /v1/decisions:batch` with `{"requests": [...]}` (up to 50) decides several planned tool calls in one round trip; results come back in request order.
- Set `"enforcement": "Shadow"` on a tool or agent manifest to watch it before enforcing: callers get `Permit` plus `shadowDecision`. The kill switch, unknown agents and audit failures are always enforced.
- An enforcement point sends its own token (scope `gateway.pep`) in `X-Pep-Authorization` next to the agent's token; the audit record names it in `enforcementPoint`.

An enforcement point (the `gateway-proxy` client) swaps a gateway token plus a Permit for a 60-second token only one tool accepts: the same token-exchange call with `audience=tool:invoices-api` and `decision_id=<id>`. Tools never see gateway or user tokens.

Admin endpoints (`/v1/killswitch`, `/v1/audit/...`, `/v1/admin/...`) need a token with the `gateway.admin` scope. Get one with the `gateway-admin` client (client credentials).

## Layout

```
src/
  DecisionGateway.Abstractions     contracts: requests, decisions, ports (FGA, audit, kill switch, registry)
  DecisionGateway.Decision.Engine  pipeline + stages + combining (no infrastructure dependencies)
  DecisionGateway.Decision.Fga     OpenFGA adapter, HybridCache decorator, store/model/tuple bootstrapper
  DecisionGateway.Infrastructure   JSON registry, in-memory/Postgres audit, in-memory/Redis kill switch, cache wiring
  DecisionGateway.Decision.Api     PDP host (JWT validation, endpoints)        + Dockerfile
  DecisionGateway.Sts              Gateway STS (client credentials, RFC 8693, tool tokens, trusted IdPs) + Dockerfile
  DecisionGateway.ServiceDefaults  OpenTelemetry, health checks, HTTP resilience
  DecisionGateway.AppHost          Aspire orchestration
deploy/     Keycloak realm, Postgres init`npolicies/   fga model + seed tuples, agent and tool manifests
scripts/    demo.ps1
tests/      unit tests
```

## Deliberate shortcuts (Phase 0/1)

- **Users come from Keycloak; agents from the STS config.** The STS trusts user tokens from the issuers in `Sts:TrustedIssuers` (Keycloak in compose) and maps `preferred_username` to `user:<name>`. Agent client secrets are throwaway values in `appsettings.Development.json`; `/dev/login` remains as an offline stand-in (`demo.ps1 -UseDevLogin`), Development only. Signing keys are PEM files in a volume (`Sts:KeysPath`), rotated every 30 days, not yet in Key Vault / an HSM.
- **No enforcement proxy yet.** Agents call the PDP directly; the YARP and MCP proxies come in Phase 1.
- **`RequireApproval` is a decision only.** There is no approval workflow or signed approval grant yet (Phase 2).
- **No policy engine yet.** Argument rules are declarative JSON, standing in for Cedar/OPA and CEL.
- **Bootstrapping happens at startup.** The PDP writes the FGA model and seed tuples itself. In production these come from policy CI/CD and sync workers.
- **No sender-constrained tokens.** There is no DPoP or mTLS, and HTTP is plain inside the compose network.
