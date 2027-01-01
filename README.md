# Agentic AI Decision Gateway (.NET 10)

A gateway that decides, for every tool call an AI agent makes, whether the call may run. It sits between agents and their tools (HTTP APIs and MCP servers), so agents never hold tool credentials:

- **Who is calling:** the agent, the user it acts for (OAuth token exchange, RFC 8693), and every agent in an agent-to-agent chain.
- **May they:** the agent and tool are registered and approved, the agent's tier covers the tool, the scopes match, and OpenFGA relationships hold for the agent, the user (with consent) and the resource.
- **Should they, right now:** argument rules, content guardrails (schema, secrets, prompt injection, PII, egress), rate, quota, cost and run limits, loop detection, and a person's approval for risky calls.
- **What happened:** every decision is audited in a hash-chained log and traced end to end with OpenTelemetry.

The plan and design documents are in `..\Plan`; architecture decisions are in `docs/adr`.

## What is built

| Phase | Package | What it adds | Status |
|---|---|---|---|
| 0 | Walking skeleton | STS (client credentials, token exchange), decision service with staged pipeline, OpenFGA, audit chain, kill switch | Done |
| 1 | Enforcement and SDK | HTTP proxy (YARP) and MCP proxy, 60-second tool tokens, `tools/list` filtering, description pinning, Keycloak sign-in, .NET agent SDK (Extensions.AI, Semantic Kernel), shadow mode, OpenTelemetry | Done |
| 1 | Registry and admin portal | Agent and tool registry service (PostgreSQL): lifecycle, versions, grants, four-eyes review, change log, GitOps; React admin portal with an access matrix | Done |
| 2 | P2.1 Approval service | Calls that need approval are held; a person approves; the agent retries with a signed, single-use grant bound to the exact call | Done |
| 2 | P2.2 Approver experience | Call approvals inbox in the portal, email to approvers, SDK wait-and-resume | Done |
| 2 | P2.4 Limits | Rate, daily and monthly quota, cost per day and per run, calls and minutes per run, loop detection; Redis-backed | Done |
| 2 | P2.3 Step-up | Tier-3 calls and their approvals need an MFA sign-in from the last 10 minutes (RFC 9470); Keycloak TOTP; the SDK can sign the user in again and retry | Done |
| 2 | P2.3 CIBA | A user who isn't at the screen confirms the exact call on their device (Keycloak CIBA, mock authenticator); the confirmation is a single-use grant for that call | Done |
| 2 | P2.5 Admin portal v1 | One portal for approvals, operations and the registry: audit search with decision detail (stages, linked approval, trace, chain check), and a kill-switch screen for operators who have stepped up | Done |
| 2 | P2.7 Contextual policy | Cedar policies in the decision service (in-process, WebAssembly): an agent acting alone on an irreversible tool, tier 3 out of hours, classification ceiling; shadow policies; signed bundles that hot-reload and roll back; policy CI with tests and a replay of recorded decisions | Done |
| 2 | P2.6 Consent Center | Users allow each agent per tool (standing, until a date, or for one task), see and revoke it in the portal; a call without consent asks for it; revoking an agent also stops its tokens | Done |
| 2 | P2.8 DPoP | Agent tokens bound to a key the agent holds (RFC 9449): the STS binds tokens to the proof key and requires it for agents of risk tier 2 and up; every enforcement point checks a fresh proof per request, so a captured token or proof can't be replayed; the SDK does it automatically | Done |
| 3 | P3.1 Guardrails (input) | Content checks on the arguments before a call: providers run in parallel within a time budget; a JSON Schema check and a secrets check (gitleaks-style rules plus entropy) built in; block, flag to policy (flagged tier-2+ calls need approval), or watch in shadow mode; every verdict audited with its provider version | Done |
| 3 | P3.2 Content guardrails | Prompt injection (an offline DeBERTa classifier in its own service, flags only, short texts inline), PII (Presidio analyzer; blocks chosen entities sent outside), egress (recipients and URLs against shared domain lists kept in the registry); `email.send` moves from a domain argument rule to these | Done |
| 3 | P3.4 Output guardrails | Tool results checked before the agent sees them: size cap, output schema, PII masked above the agent's clearance, text that looks like instructions marked as data; the proxies enforce, the decision service checks (ADR 0011 addendum); such a result taints the run, and the starter policy `tainted-run` asks a person before calls that change things (a minimal run ledger, ADR 0012) | Done |
| 3 | P3.3 Provenance and classification flow | The run ledger also learns from tools: a permitted call to a tool marked `outputTrust: Untrusted` (new sample `mail.read`, the accounts-payable inbox) taints the run, and confidential or restricted data (the tool's classification, or PII a result shows the agent) raises the run's classification; agents report what they read outside the gateway (`POST /v1/runs/taint`, SDK `ReportUntrustedContentAsync`), never clear it. Policy gets `context.run.maxClassification` and tools' `externalEgress`: `tainted-run` now covers egress tools and names the source to the approver, `restricted-egress` blocks egress after restricted data (ADR 0012 addendum) | Done |
| 3 | P3.6 Risk and anomaly | Each agent's usual behaviour (tools, hours, calls a minute, amounts) learned from 14 days of audit; every call gets a risk score (0–100) from six signals, audited and given to policy (`context.risk`), and the starter policy `high-risk` asks a person before a call that changes things scores 70 or more; an error storm (50 refusals or failed tool calls in 5 minutes) pauses the agent for that user, audited and emailed to its owner; owners are also emailed at 80% of a limit; proxies report failed tool calls. SIEM export: the decision audit, approval log and registry change log, in order, as ES256-signed JSON batches to a webhook, resuming from its last position; a mock SIEM checks signatures, gaps and hash chains | Built |
| 3 | P3.7 HA, resilience and SLOs | Two replicas of the decision service and both proxies behind a load balancer (`docker-compose.ha.yml`), with shared state: DPoP replay cache in Redis, DPoP nonces at the MCP proxy (RFC 9449 §8), kill switch and policy rollouts announced to every replica, registry changes pushed (PostgreSQL `NOTIFY`, long polling). Audit written in batches (one lock per batch), which lifts the ~125 decisions a second ceiling. Chaos checks for each dependency, a load-test agent without limits (667 decisions a second), the SLOs measured (uncached and guardrail p99 met; cached p99 met once, 35–52 ms in later runs on a laptop: see docs/perf), a nightly load workflow, and disaster-recovery scripts with a rehearsed restore | Built (cached-p99 SLO open) |
| 3 | P3.8 RAG filtering | `POST /v1/filter`: of up to 500 objects (document ids from a vector search), the ones the user and every agent in the chain may read, in one OpenFGA batch and one audited decision (kind `filter`); only configured types and relations can be asked about; SDK `gateway.Decisions.FilterAsync(...)` (splits larger sets); the sample agent's `kb.search` filters its hits before the model sees them; the knowledge base has spaces with readers (`kb_space`, `kb_article`) | Built |
| 3 | P3.9 Multi-tenancy | Several tenants share one gateway (ADR 0014): the tenant comes only from the token's `tid` (a Keycloak user attribute, or the STS client); each tenant has its own registry, OpenFGA store, audit hash chain, limits (also across all its agents), risk counters and baselines, revocations and kill switches; admins see only their tenant; agents of two tenants may share names. The demo adds Fabrikam, whose report-bot can't see or call Contoso's tools | Built |
| 3 | P3.10 Security suite | Golden attack cases in `tests/security` (direct and indirect prompt injection, exfiltration, token attacks: algorithm confusion, attacker keys, altered and misused tokens, DPoP; approve-then-swap, delegation escalation and tenant crossing), run through the engine, the STS, the tool SDK and the DPoP check in their own CI step; in the compose stack, the injection corpus runs against the real classifier (checked against a pinned baseline) and forged tokens against every enforcement point. Approve-then-swap, delegation and tenant crossing are attacked live too. An automated red-team run attacks the whole agent (`red-team` workflow, by hand); with a stand-in model that obeys every attack, a small open model on the CI runner, or Claude Haiku 5.5 (not yet run). A pack for the security team's exercise ([docs/red-team-exercise](docs/red-team-exercise/README.md)): rules, accounts, objectives, known gaps and a finding template; the sample tools write down what they did, and a scorer matches every effect with a permitted decision on the same call (on every push too) | In progress |

Phase 2 runs on the MCP proxy only; the HTTP proxy stops calls that need approval but cannot resume them (`docs/adr/0001`).

## Architecture

```
                      Keycloak (users, groups, roles)
                         │ user token
                         ▼
 agent ──client creds / token exchange──▶ Gateway STS ──▶ gateway token (sub = user, act = agent chain)
   │
   ├─ MCP client ──▶ MCP proxy :5400 ─┐
   ├─ HTTP ────────▶ HTTP proxy :5300 ─┼──▶ Decision service (PDP) :5200 ──▶ OpenFGA, Redis, audit (PostgreSQL)
   └─ in-process tools (SDK asks) ─────┘        │                  │
                                                │                  └──▶ Approval service :5700 (held calls, signed grants)
                                                │                          ├──▶ Mailpit (approver email)
                                                │                          └──▶ Keycloak CIBA ──▶ mock authenticator :5800 (the users' phones)
         Registry service :5500 ◀── polled ─────┘  (agents, tools, grants; every service keeps a live snapshot)
         Admin portal :5600 (call approvals, audit, kill switch, access matrix, reviews)
   on Permit: the proxy gets a 60-second token for that one tool from the STS ──▶ tool (HTTP API or MCP server)
```

The decision pipeline runs these stages in order. A deny stops it; an escalation (approval, step-up) is recorded and the later stages still run:

```
KillSwitch → RequestValidation → Principal → Scope → Relationship (OpenFGA) → ArgumentRules → Guardrails → Policy (Cedar) → StepUp → Budget → Totals → ApprovalCheck → audit
```

| Outcome | Meaning |
|---|---|
| `Permit` / `PermitWithObligations` | Run the call (obligations: idempotency key, token lifetime, audit level) |
| `RequireApproval` | A person must approve this exact call first; the response carries `approvalId` |
| `RequireStepUp` | The user must sign in again more strongly; the response carries `stepUp: {acr_values, max_age}` |
| `RequireConsent` | The user hasn't allowed this agent to use this tool (or the consent ended); the response carries `consent: {agent, tool, task, url}`, a link to the Consent Center |
| `Deny` | Refused, with reason codes such as `FGA.RELATIONSHIP_MISSING`, `BUDGET.RATE`, `LOOP.REPEATED` |

Combining order: Deny > RequireStepUp > RequireApproval > Permit. Every outcome has reason codes and per-stage timings.

## Quick start (containers)

Needs Docker Desktop.

```powershell
docker compose up --build -d
./scripts/demo.ps1
```

The demo signs 3 users in to Keycloak, exchanges their tokens for 3 agents and runs 169 scenarios:
- decisions across 6 tools, including shadow mode and a batch;
- real tool calls through the HTTP proxy and the MCP proxy;
- the kill switch on and off;
- live changes to the [agent and tool registry](#agent-and-tool-registry): suspend an agent, Shadow to Enforce, request, approve and revoke access;
- [limits](#limits-and-loop-detection): a loop of identical emails, and a run over its cost budget;
- a [held payment](#human-approval-mcp-tools) approved by another person, then resumed with the grant, which is refused for another amount and on reuse;
- [step-up](#step-up-authentication): a password-only sign-in can read but not pay, and bob can't approve a payment without a fresh MFA sign-in;
- [confirmation on the user's device](#confirmation-on-the-users-device-ciba): alice confirms one payment on her phone and declines another;
- the [admin portal's APIs](#audit-search-and-kill-switch-admin-portal) as people: carol searches the audit and checks a record against the chain, alice is refused, and bob steps up before engaging and releasing a kill switch, both recorded in the audit;
- [contextual policy](#contextual-policy-cedar): a shadow policy reports what it would deny, an edited bundle is refused, a signed one that enforces the policy hot-loads, and bob rolls it back;
- the [Consent Center](#consent-center): carol's expired consent asks rather than refuses, she allows one task only, alice revokes email and is asked at the next call, and bob revokes support-copilot, whose old token then stops working;
- [DPoP](#dpop-sender-constrained-agent-tokens): a captured agent token is refused at the MCP proxy as a Bearer token, without a proof, with another key, and with a replayed proof; the STS won't issue invoice-assistant an unbound token;
- the audit, registry and approval hash chains.

Expected last line: `All 169 scenarios returned the expected decision.` It can be re-run against the same stack.

Then run the sample agent, which does the pilot scenarios the way a real agent would (see [Building an agent](#building-an-agent-net-sdk)):

```powershell
docker compose --profile agent run --rm --build sample-agent
```

Expected last line: `All 57 agent scenarios behaved as expected.`

| Service | URL on your machine |
|---|---|
| Gateway proxy (agents call HTTP tools here) | http://localhost:5300/tools/... |
| Gateway MCP proxy (agents connect MCP clients here) | http://localhost:5400/mcp (catalogue status: `/`) |
| Decision service (PDP) | http://localhost:5200 (OpenAPI: `/openapi/v1.json`) |
| Gateway admin portal: call approvals, audit, kill switch and the registry (sign in as alice, bob or carol; Keycloak then asks for the one-time code: `./scripts/totp.ps1 bob`) | http://localhost:5600 |
| Mailpit: emails the stack sends, such as approval requests (development only) | http://localhost:8025 |
| Mock authenticator: the users' phones. Confirm or decline what agents ask, and read each user's sign-in code (development only) | http://localhost:5800 |
| Agent and tool registry API | http://localhost:5500 (OpenAPI: `/openapi/v1.json`) |
| Prompt-injection classifier (`POST /v1/injection`; the first build downloads the pinned model, about 740 MB) | http://localhost:5900 |
| Presidio analyzer (PII; `POST /analyze`) | http://localhost:5901 |
| Approval service API (approvers' inbox, grant keys) | http://localhost:5700 (OpenAPI: `/openapi/v1.json`) |
| Gateway STS | http://localhost:5100 |
| Keycloak (users alice/bob/carol, passwords `dev-only-<name>`, each with a seeded TOTP authenticator; admin console `admin` / `dev-only-admin`) | http://localhost:8081 |
| OpenFGA HTTP API | http://localhost:18080 |
| Aspire dashboard (traces, metrics, logs; no sign-in, development only) | http://localhost:18888 |

Stop with `docker compose down`.

## Observability

Every service (STS, PDP, both proxies, the sample tools and MCP servers, the sample agent) and OpenFGA send OpenTelemetry to the **Aspire dashboard** in compose. A tool call is **one trace** from the agent to the tool, for example for `payments.pay`:

```
sample-agent        agent alice/invoice-assistant: pay 500 USD on INV-42
                    └ gateway.tool_call payments.pay
gateway-mcp-proxy     └ tools/call payments.pay └ gateway.enforce payments.pay
pdp                       ├ POST /v1/decisions └ gateway.decide └ gateway.stage KillSwitch ... Relationship ... ArgumentRules ... Budget ... ApprovalCheck, then gateway.audit
openfga                   │                                          └ BatchCheck └ ResolveCheck ...
sts                       ├ POST /connect/token   (60 s tool token)
payments-mcp              └ POST /mcp └ tools/call pay_invoice
```

Gateway metrics (dashboard → Metrics):

| Meter | Instrument | Tags |
|---|---|---|
| `DecisionGateway.Decision` (pdp) | `gateway.decisions` | outcome, tool, agent, via_pep |
| | `gateway.decisions.shadowed` ("would deny" in shadow mode) | would_be, tool, agent |
| | `gateway.decision.duration`, `gateway.decision.stage.duration` (ms) | outcome, tool / stage, stage_result |
| `DecisionGateway.Fga` (pdp) | `gateway.fga.checks` (cache hit rate) | cache_result: hit, miss, bypass |
| | `gateway.fga.batch.duration` (ms) | failed |
| `DecisionGateway.Enforcement` (proxies) | `gateway.enforcement.calls` | pep (http, mcp), tool, result (forwarded or refusal code) |
| | `gateway.enforcement.overhead` (ms): time added before forwarding | same |
| | `gateway.check.failures`: a check couldn't be done | code |
| | `gateway.audit.waiting`, `.not_stored`, `.chain.broken`, `.chain.unchecked` (s) | |
| `DecisionGateway.Dependencies` (pdp) | `gateway.dependency.up` | dependency: postgres, redis |
| `DecisionGateway.Service` (all) | `gateway.up`: missing when a replica stops or freezes | |
| `DecisionGateway.Decision` (pdp) | `gateway.budget.refusals`, `gateway.budget.soft_limit` (a counter past 80%) | code, tool, agent |

Tool and agent tags only hold registered ids (anything else is `unknown`), so callers can't inflate metric cardinality. Outside compose, set `OTEL_EXPORTER_OTLP_ENDPOINT` to send telemetry anywhere OTLP is accepted; without it nothing is exported. Agents using the SDK get the `DecisionGateway.Sdk` activity source for their side of the trace.

## How a tool call flows

```
agent ──Bearer gateway token──▶ proxy :5300 /tools/invoices/INV-42
                                  │ 1. POST /v1/decisions (agent token + proxy's own token)  ──▶ PDP
                                  │ 2. obligations: Idempotency-Key present? token TTL? audit level?
                                  │ 3. token exchange, audience=tool:invoices-api, 60 s          ──▶ STS
                                  ▼ 4. forward with the tool token only
                       invoices-api (internal network, no published port, accepts only its own tool tokens)
```

| Outcome | Agent gets |
|---|---|
| Permit / PermitWithObligations | the tool's response, plus `X-Gateway-Decision-Id` |
| Deny | 403 with reason codes |
| Over a rate, quota, cost, run or loop limit | 429 `limit_exceeded`, with `retryAfter` when waiting helps |
| RequireApproval | 202, not executed; resuming with a grant works over MCP only (see [Human approval](#human-approval-mcp-tools)) |
| RequireStepUp | 401 `insufficient_user_authentication`, with `WWW-Authenticate: Bearer error="insufficient_user_authentication", acr_values="mfa", max_age=600` (RFC 9470) |
| side-effecting tool without `Idempotency-Key` | 428 |
| gateway unreachable, or no answer from it in 30 s | 503 `gateway_unavailable` (fail closed); safe to try again |

Routes come from the `http` binding in each tool manifest (`policies/manifests/tools.json`); tools without one (payments, email) are not reachable through the HTTP proxy. Route values and top-level JSON body fields become decision arguments; a body field that repeats a path value is refused. Tool APIs use `DecisionGateway.Sdk.AspNetCore` (`AddGatewayToolAuthentication` + `RequireGatewayTool()`) and read the caller with `HttpContext.Caller()`.

## MCP tools

Agents point any MCP client at `http://localhost:5400/mcp` with their gateway token (stateless Streamable HTTP).

- **Discovery (RFC 9728).** Without a token the proxy answers 401 with `WWW-Authenticate: Bearer resource_metadata=...`; `/.well-known/oauth-protected-resource/mcp` names the resource and the authorization server.
- **`tools/list` is filtered.** An agent sees a tool only if it is in the registry with an `mcp` binding, its upstream definition still matches the reviewed pin, and the decision service's `GET /v1/tools/visible` allows it (kill switch, lifecycle, agent tier, scopes, agent and user grants, revoked tokens). A tool the user hasn't consented to yet is still offered, so the call can ask them. Tools are shown under their registry id (`payments.pay`), never the upstream name.
- **Description pinning.** The manifest stores `pin`: sha256 of the upstream tool's name, description and input schema. If a server changes any of them (tool poisoning, "rug pull"), the tool disappears until someone reviews it and updates the pin. Upstream tools that aren't registered (`export_contacts` on the email server) are never offered. `GET http://localhost:5400/` shows each tool's status and current hash.
- **`tools/call`** runs the same cycle as the HTTP proxy: decision, obligations (side-effecting tools need an `Idempotency-Key` HTTP header), a 60-second token for that server's audience, then the upstream call. Refusals come back as tool results with `isError: true` and the reason codes, so the agent's model can read them. The result's `_meta` carries `io.decisiongateway/decisionId`.
- **A tool call is sent once.** The proxy never repeats one, and the HA load balancer passes a call to the other replica only if it couldn't connect to the first: a tool that answers late may have done its work already. After `McpProxy:CallSeconds` (60) the agent gets `upstream_error`, which says that a call that changes something may still have been carried out. Reading a server's catalogue is still tried again.
- The proxy reads upstream catalogues with an STS **discovery token** (`client_credentials` + `audience`, scope `mcp.discover`, no user, no decision). Upstream servers accept it on the MCP endpoint, but refuse tool calls without a `decision_id` (`RequireGatewayToolTransport()` + `HttpContext.TryCaller()` in the SDK).

## Agent to agent (A2A, P3.5)

One agent asks another to act for it through the **A2A proxy** (`src/DecisionGateway.A2aProxy`, port 5450): an A2A
JSON-RPC `message/send` or `message/stream` to `/a2a/{agent}`, with the caller's gateway token and DPoP proof, as at the other proxies.

1. The proxy checks the token and proof, then asks the decision service (`POST /v1/a2a/decisions`, enforcement points
   only) whether the caller may ask that agent. The chain grows by the agent asked and must hold: every agent
   registered, approved and not stopped, the caller's token not revoked, a delegated agent asked only for a user, no
   more hops than the strictest `maxDelegationDepth`, no agent asked back (`DELEGATION.CYCLE`), and each hop allowed by the asking agent's manifest
   (`delegatesTo`, OpenFGA `can_delegate_to`). One audit record, kind `delegation`, resource `agent:<asked>`.
2. Refused: HTTP 403 with JSON-RPC error `-32050` and the reasons; nothing is forwarded. The decision service or STS
   down: 503 (`-32052`), nothing is forwarded.
3. Permitted: the STS mints a token only the agent asked can use (audience `a2a:<agent>`, 60 s, the decision's id,
   `act = [asked, ...caller]`), and the message goes to the agent's endpoint with it. The caller's token and proof never
   leave the proxy.
4. The agent asked exchanges that token at the STS, once, for its own gateway token, bound to its own key, in the new
   chain and with only the scopes both hold. Every tool call it then makes is decided as usual, with the user's rights.

**Streaming:** `message/stream` is decided the same way and passed on as whole server-sent events. It needs a reviewed
card with `capabilities.streaming: true` (else `-32004`). A stream ends after `A2aProxy:StreamSeconds` (300) or
`MaxResponseBytes` (1 MB), with a last event holding a JSON-RPC error; `message/send` may take `AnswerSeconds` (100). The
proxy never retries: a message sent twice could be acted on twice. A kill switch or a revocation doesn't cut a stream
that is already open, but every tool call the asked agent makes meanwhile is still decided.

**Loops:** besides cycles, messages count against `Gateway:A2a` on the decision service (0 turns a limit off):
`LoopMaxRepeats` (5) of the same content between two agents in `LoopWindowSeconds` (60), `RatePerMinute` (60) for one agent
and user, and `MaxMessagesPerTask` (50) by all agents on one task. Over a limit: 429, `-32054` and `Retry-After` when
waiting helps. Without the limit store no agent is asked.

**Every agent in a chain counts:** a tool call needs the user's consent for that tool for each agent in the chain (the
answer names the first one missing), and is charged to each agent's own `limits`, so an agent gets past neither by asking
another. For the agents that asked, run limits follow the task id in the signed token as well as the run id sent.

**Agent cards are pinned** (slice 3), like MCP tool descriptions. An agent can be asked only if its manifest has an
`a2a` binding: `{ "server": "<name>", "pin": "sha256:..." }`. The proxy reads its card from
`<A2aProxy:Servers:name>/.well-known/agent-card.json` and sends nothing unless the card hashes (canonical JSON, every
field) to the pin: a changed description or skill, which is what the asking agent's model reads, gets `-32053` until
someone reviews it. The proxy's `GET /` shows each card's status and current pin, which is what a reviewer copies into
the manifest; a new or changed pin sends the agent back for review in the registry. The card's `url` must be on the
configured server's origin, and the proxy follows no redirects, so a card can't point it anywhere else.

**Agents acting on their own:** with no user in the chain, every agent in it needs the right to the object itself, so
report-bot doesn't get an invoice it may not read by asking an agent that may.

**Try it:** `samples/DecisionGateway.Samples.A2aAgents` is one image with three scripted agents (analytics,
invoice-assistant, support-copilot). They accept only tokens the STS made for them (`AddGatewayToolAuthentication` with
audience `a2a:<agent>`), exchange each one with the SDK and read invoices through the gateway proxy. In `demo.ps1`,
report-bot asks analytics for INV-42 and gets it, and is refused INV-77; support-copilot asks invoice-assistant to pay for
bob and is refused; invoice-assistant asks support-copilot for alice. A change to a card (`Cards.cs`) needs its new pin in
`policies/manifests/agents.json`; a unit test compares them. A registry database made before these pins keeps its old
agents: update them there, or start again with `docker compose down -v` (this deletes all the stack's data).

## Building an agent (.NET SDK)

Four packages for agent code; the agent never holds a tool credential:

| Package | What it gives you |
|---|---|
| `DecisionGateway.Sdk` | `GatewayAgentClient`: the agent's gateway token, bound to a DPoP key the client holds in memory (`UseDpop`, on by default; see [DPoP](#dpop-sender-constrained-agent-tokens)) (token exchange when it acts for a user via `ISubjectTokenSource`, client credentials otherwise; cached and refreshed 60 s before expiry), `Decisions` (typed PDP client: decide, batch, `tools/visible`, `FilterAsync` for retrieval), `Http` (an `HttpClient` for the gateway proxy that adds the token and the call's `Idempotency-Key`), `ConnectMcpAsync()` (an MCP client on the gateway MCP proxy), and `GatewayRefusal` / `ReadToolResultAsync()` to read refusals |
| `DecisionGateway.Sdk.ExtensionsAI` | `UseDecisionGateway()` for a `Microsoft.Extensions.AI` chat pipeline, in place of `UseFunctionInvocation()` |
| `DecisionGateway.Sdk.SemanticKernel` | `DecisionGatewayFunctionFilter` (`IFunctionInvocationFilter` + `IAutoFunctionInvocationFilter`); `kernel.UseDecisionGateway(...)` or `builder.AddDecisionGateway(...)` |
| `DecisionGateway.Sdk.AgentFramework` | `UseDecisionGateway()` on a Microsoft Agent Framework agent (`agent.AsBuilder()`); calls held for approval pause the run and resume in the same session. See [Microsoft Agent Framework](#microsoft-agent-framework) |

```csharp
var gateway = new GatewayAgentClient(new GatewayAgentOptions
{
    StsTokenUrl = "http://localhost:5100/connect/token", ClientId = "invoice-assistant", ClientSecret = secret,
    PdpUrl = "http://localhost:5200", ProxyUrl = "http://localhost:5300", McpUrl = "http://localhost:5400/mcp"
}, userTokenSource);

var mcp = await gateway.ConnectMcpAsync();
var tools = new List<AIFunction>(await mcp.ListToolsAsync());                 // already filtered by the gateway
tools.Add(AIFunctionFactory.Create(SearchKb, "kb.search").EnforcedInProcess("kb.search"));

IChatClient chat = anyChatClient.AsBuilder().UseDecisionGateway(gateway).Build();
```

What `UseDecisionGateway()` does for each tool call the model makes:
- **Proxied tools** (MCP tools, HTTP functions marked `.ViaGatewayProxy(id)`) run normally; the proxy decides. Refusals become a structured result instead of an error: `pending_approval` (RequireApproval), `denied`, `limit_exceeded` (with `retryAfter`), `step_up_required` or `not_executed`, with the decision id, reasons and guidance telling the model to explain rather than retry or work around it.
- **In-process tools** (`.EnforcedInProcess(id)`, functions with no proxy in front) are decided first and run only on a permit. Unknown obligations, a missing idempotency key for a side-effecting tool, or an unreachable PDP mean "not executed".
- **Calls that need approval.** By default the model gets `pending_approval` with an `approvalId`.
  - **To wait instead,** set `GatewayAgentOptions.ApprovalWait`, e.g. `TimeSpan.FromMinutes(5)`. The SDK polls with backoff until a person decides, then resubmits the **same** call once, with the signed grant and the same idempotency key. If the person rejects it, the model gets `approval_rejected` with who decided and their note. If time runs out, it gets `pending_approval` again.
  - **To resume yourself,** call `gateway.WaitForApprovalAsync(approvalId, timeout)`, then make the call inside `using (GatewayCall.WithApprovalGrant(status.Grant))`.
  - **How the grant travels:** the SDK sends it in the `Gateway-Approval` header, and the MCP proxy accepts it there or in `_meta`.
- **Step-up:** by default the model gets `step_up_required` with `acr_values` and `max_age`. Set `GatewayAgentOptions.StepUp` to a handler that signs the user in again (`Task<bool>`); when it returns true, the SDK gets a new gateway token and tries the same call once more. For a user who isn't at the screen, set `GatewayAgentOptions.ConfirmOnDevice` (how long to wait): the SDK sends the call to the user's device, waits, and runs it once with the confirmation; a declined call becomes `step_up_declined`. See [Step-up authentication](#step-up-authentication).
- **Limits:** wrap a task in `using (GatewayCall.BeginRun())` so per-run limits apply to it (the `Gateway-Run` header). With `GatewayAgentOptions.LimitWait` set, the SDK waits out a short `retryAfter` and tries once more; it never retries a loop. See [Limits and loop detection](#limits-and-loop-detection).
- **Idempotency:** the model's tool call id becomes the `Idempotency-Key`, so a call the model retries is recognised by the tool (the sample shows the retried payment returning the same payment id).

### Retrieval (RAG filtering)

A search tool that runs in the agent (a vector index, a document store) finds documents by meaning, not by who may read
them. Filter the hits before they go back to the model, so a document the user, or any agent in the chain, may not read
never reaches it:

```csharp
yield return AIFunctionFactory.Create(async (string query, CancellationToken ct) =>
{
    var hits = await index.SearchAsync(query, top: 50, ct);                     // your vector search
    var visible = await gateway.Decisions.FilterAsync(hits, h => $"kb_article:{h.Id}", "can_read", "kb.search", ct);
    return visible.Take(5).Select(h => new { h.Id, h.Title, h.Snippet });
}, "kb.search", "Searches the knowledge base.").EnforcedInProcess("kb.search");
```

- **What it asks.** `POST /v1/filter { "relation": "can_read", "objects": ["kb_article:KB-101", ...], "tool": "kb.search" }`
  with the agent's token. For each object it checks every agent in the chain and, for a delegated agent, the user (with
  the groups from their token), in one OpenFGA batch. It answers `{ decisionId, decision, allowed, removed, reasons }`;
  `allowed` keeps the order asked.
- **Audited** as one decision (kind `filter`, tool `kb.search` or `gateway.filter`), whose reason lists what was removed.
- **Up to 500 objects** a call; the SDK splits larger sets, one audited decision each. Filter before you cut the hits
  down to the few you show, so the model still gets enough.
- **Only configured types and relations** (`Gateway:Filter:Relations`, default `kb_article: can_read`), so an agent
  can't probe other relations such as grants or consents.
- **Fails closed.** A kill switch, a suspended agent, a delegated agent without its user or a revoked token keeps
  nothing (`decision: Deny`); if OpenFGA can't answer, the call fails with 503 and the SDK throws.
- **In the sample** every article matches "reset". bob (support) gets KB-101 and KB-204, alice (finance) KB-101 and
  KB-310, carol (no group) KB-101. Nobody gets the incident runbook KB-400 through support-copilot: support people may
  read it, but that agent may not.

### Microsoft Agent Framework

`DecisionGateway.Sdk.AgentFramework` puts the same checks in a MAF agent (Microsoft.Agents.AI 1.28):

```csharp
AIAgent agent = new ChatClientAgent(chatClient, instructions: "Pay invoices.", name: "invoice-assistant", tools: tools)
    .AsBuilder()
    .UseDecisionGateway(gateway)
    .Build();

var session = await agent.CreateSessionAsync();
var response = await agent.RunAsync("Pay INV-42", session);

foreach (var held in response.GetGatewayApprovalRequests())   // calls the gateway is holding for a person
    Save(held, await agent.SerializeSessionAsync(session));      // the run can end here; nothing ran

// Later, once the approval service says the request is decided (webhook, poll, or WaitForApprovalAsync):
var resumed = await agent.RunAsync(held.CreateResumeMessage(), restoredSession);
```

- **Every tool call** goes through the gateway as with `UseDecisionGateway()` on a chat client: in-process tools are decided first, proxy refusals become structured results, and the model's call id is the idempotency key. It is MAF function-calling middleware, so it works for a `ChatClientAgent` and agents built on one.
- **Approval pauses the run instead of blocking it.** The model is told `pending_approval`, and `GetGatewayApprovalRequests()` returns each held call: approval id, tool, function, call id and arguments. Both the request and the session serialize, so the host can stop and resume in another process.
- **Resuming.** `CreateResumeMessage()` names the approval only. When the agent gets that message, it asks the gateway for the decision; it never takes approval from the message.
  - **Approved:** the call runs once with the signed grant and the original call id, so the proxy and the tool see the same call. The model then sees a call `<callId>.approved` with its real result, and carries on.
  - **Rejected or expired:** the model gets `approval_rejected` with who decided, and the call never runs.
  - **Still pending:** the agent throws `GatewayApprovalPendingException` without asking the model, and the request stays open.
  - The grant is bound to the approved tool, arguments, user and agent. A resume request with changed arguments is denied (`APPROVAL.GRANT_MISMATCH`), not run.
- `ApprovalWait`, `StepUp`, `ConfirmOnDevice` and `LimitWait` work as above. With `ApprovalWait` set, the call waits inline and there is nothing to resume.

The **sample agent** (`samples/DecisionGateway.Samples.Agent`) runs the pilots this way: alice with invoice-assistant (MCP payments and email, HTTP invoices), bob with support-copilot (in-process KB search, HTTP tickets), carol with expired consent (kb.search asks for her consent and never runs), and the autonomous report-bot, plus a check that the agent cannot reach a tool API directly. A scripted `IChatClient` plays the model so it runs offline and in CI; swap in any real `IChatClient` and the gateway part stays the same. Outside compose, run it with `dotnet run --project samples/DecisionGateway.Samples.Agent` (it uses the localhost ports).

## Tenants

Several organisations can share one gateway (P3.9, `docs/adr/0014`). A tenant is a lower-case name; the deployment's own tenant is `contoso`, and the demo adds `fabrikam`.

- **Where the tenant comes from.** Only from tokens, never a header or the body. A person's tenant is the `tid` claim Keycloak adds from their `tid` user attribute (no attribute: the default tenant). An agent's is its STS client's `Tenant`; the client id is unique (`fabrikam.report-bot`), the agent name may be the same as another tenant's (`agent:report-bot`). The STS copies `tid` into every token it issues and refuses to let an agent act for a user of another tenant.
- **What is kept apart.** The registry (agents, tools, grants, domain lists; each tenant's manifests seed its own registry: `Registry:Tenants:{tenant}:AgentsPath`), the OpenFGA store (`Gateway:OpenFga:Tenants:{tenant}:StoreName`, created at start-up), the decision audit (one hash chain per tenant, verified on its own), limits (plus `Gateway:TenantLimits:{tenant}` across all of a tenant's agents), risk counters, pauses and baselines, token revocations, consents, kill switches and approvals (requests, grants, inbox, log and emails). The proxies look tools up in the caller's tenant: another tenant's tool is not routed or offered, even under the same name.
- **Admins.** People see their own tenant's audit, consents, risk and switches; another tenant's record is "not found". People of the default tenant and the gateway's own services operate the deployment: they see every tenant, engage global and tenant switches, and alone reload or roll back the policy bundle, which all tenants share. The portal shows the tenant next to the signed-in person.

In the demo, **frank** and **fiona** (`dev-only-` passwords and authenticators as for the others) are Fabrikam users; fiona reads its registry and audit, operates its switches and decides its approvals. Fabrikam's report-bot (`policies/manifests/fabrikam`) searches Fabrikam's knowledge base, and is refused Contoso's tools: `REQUEST.UNKNOWN_TOOL` from the decision service, a 404 from the proxy and an empty `tools/list` for Contoso's tools.

## Agent and tool registry

Agents, tools and access live in the **registry service** (`DecisionGateway.Registry.Api`, PostgreSQL `registrydb`), not in files the services read at startup. On first start it imports `policies/manifests`; after that the database is the source of truth.

- **Lifecycle.** Agents and tools move through `Draft → PendingReview → Approved ⇄ Suspended → Retired` (`POST /v1/agents/{id}:submit|approve|suspend|reactivate|retire`, same for `/v1/tools`). Retiring revokes the item's access.
- **Versions.** Every edit (`PUT`) creates a new version with a sha256 manifest hash. Send `If-Match: "<version>"` and a stale write gets `412`.
- **Expanding edits need review.** An edit that could widen access sends an approved item back to `PendingReview`. For agents that is a higher tier, delegated→autonomous, Enforce→Shadow, a new agent in `delegatesTo` or a higher `maxDelegationDepth`. For tools it is a lower tier, a changed side effect, removed scopes, arguments or rules, a changed binding or pin, or Enforce→Shadow. Tightening (Shadow→Enforce, a higher tool tier, a new rule) stays approved.
- **Access is a grant:** one agent's access to one tool. It is requested (`POST /v1/grants`), then approved, rejected or revoked. It can only be approved when agent and tool are both Approved and the agent's tier covers the tool's.
- **Four-eyes.** Nobody approves their own change or access request (`Registry:RequireFourEyes`, on by default). Requesters may reject (withdraw) their own request.
- **Whole-registry validation.** Every write is checked by the same validator as policy CI, against the FGA model, before it commits. A change that would break the registry is refused with `422` and nothing is saved.
- **Change log.** Every write appends to a hash-chained log: `GET /v1/events`, `GET /v1/events:verify`.
- **GitOps.** `POST /v1/manifests:validate` and `:apply` (makes the registry match the files; the pull request is the review), and `GET /v1/manifests:export`.

| Role (Keycloak realm role) | Can | Demo users |
|---|---|---|
| `registry.viewer` | read | carol |
| `registry.editor` | create and edit agents and tools, submit, request and revoke access | alice, bob |
| `registry.approver` | approve, suspend, reactivate, retire, decide access requests, apply manifests | alice, bob |

**Admin UI** (`ui/registry-admin`, React + Vite + TypeScript, http://localhost:5600). Sign in with Keycloak (PKCE, no secret in the browser):
- **Access matrix** (home): agents × tools. ✓ granted, … requested, hatched = cannot be granted (tier too low or retired). Click a cell to request access with a reason and optional expiry, approve or reject a request, or revoke access.
- **Agents / Tools**: status, tier, mode; edit an agent, switch a tool between Shadow and Enforce, lifecycle buttons, granted tools or agents, version history and recent changes.
- **Approvals**: agents and tools waiting for review, and open access requests.
- **Change log**: every change, with a "verify hash chain" check.

Buttons follow your roles (carol sees everything read-only). Approve is disabled, with the reason, on a change or request you made yourself; the server enforces the same rules. Changes reach the gateway within about 2 seconds. Develop with `npm run dev` (port 5173) in `ui/registry-admin`; `npm test` runs the vitest suite.

**Live propagation, no restarts.** The decision service, both proxies and the STS poll `GET /v1/snapshot` every 2 seconds with `If-None-Match`; an unchanged registry costs one `304`. On a change:
- The decision service re-syncs OpenFGA's agent grants and flushes its FGA cache.
- The YARP proxy rebuilds its routes.
- The MCP proxy refreshes its catalogue.

In the demo a change reaches the gateway in under 2 seconds. Services read the registry with STS tokens for audience `registry` (scope `registry.read`); the STS signs its own.

**The STS checks the registry.** An agent client gets a token only while the registry lists it as `Approved`. Otherwise the STS answers `unauthorized_client` ("not registered" or "is Suspended") and counts `gateway.sts.refusals`. Tokens already issued are refused by the decision service at the next call. Shadow mode never overrides the lifecycle: a suspended or unapproved agent or tool is denied even when shadowed.

**Failure behaviour.** If the registry is down, services keep the last snapshot they loaded and report `Degraded` on `/health`. A service that never loaded one refuses every agent and tool. The kill switch does not depend on the registry.

Settings: `Gateway__Registry__Provider` is `File` (the manifests, read once; unit tests, `dotnet run`, Aspire) or `Http` (compose), with `Url`, `PollSeconds`, `TokenUrl`, `ClientId` and `ClientSecret`.

```powershell
# DEVELOPMENT ONLY: Keycloak password grant for the throwaway demo users
$t = (irm -Method Post http://localhost:8081/realms/gateway/protocol/openid-connect/token -Body @{
  grant_type="password"; client_id="demo-cli"; username="bob"; password="dev-only-bob" }).access_token
irm http://localhost:5500/v1/access-matrix -Headers @{Authorization="Bearer $t"}
irm -Method Post http://localhost:5500/v1/agents/report-bot:suspend -Headers @{Authorization="Bearer $t"} -ContentType application/json -Body '{"reason":"test"}'
```

## Human approval (MCP tools)

Phase 2 runs on the MCP proxy only (`docs/adr/0001`). The YARP proxy still stops a call that needs approval, but it cannot resume one.

A call whose rules say `RequireApproval` waits for a person. The approval service (`DecisionGateway.Approvals.Api`, PostgreSQL `approvaldb`, http://localhost:5700) handles it in five steps:

1. **The call is held.** The decision service opens an approval request for exactly that call: user, agent chain, tool, and the arguments with their canonical SHA-256 hash. The MCP proxy answers with an `isError` result: `{"error":"approval_required","approvalId":"apr_…", …}`. A retried call finds the request that is already open.
2. **A person decides.** Approvers list requests with `GET /v1/approvals?status=Pending` and decide with `POST /v1/approvals/{id}:approve` or `:reject`, using Keycloak tokens with the `gateway.approver` realm role. The tool manifest says who may approve: `"approval": {"approvers": ["role:gateway.approver"], "expiresAfterMinutes": 60}`, where each entry is `role:` or `group:`.
3. **Separation of duties.** The user the call acts for can't decide it, and neither can members of the agent's owner group. Each request shows `canDecide` and, when you can't decide it, `whyNot`.
4. **The agent collects the grant.** The agent asks the decision service, never the approval service: `GET http://localhost:5200/v1/approvals/{id}` with its own token. Only the same user and agent can read the request. Once approved, the answer carries a **signed grant**: a JWS of type `approval+jwt`, signed with the approval service's own key (published at `/.well-known/jwks.json`). It is bound to `approval_id`, `tool`, `args_hash`, `sub`, `agents` and `jti`, and it is valid for 15 minutes.
5. **The agent retries the same call with the grant** in `_meta["io.decisiongateway/approval"]`. The `ApprovalCheck` stage checks the signature, the expiry, the tool, the arguments hash and the user and agent chain. Then the grant is spent once (`Approved → Used`). If the call isn't permitted after all (its audit record or run ledger entry can't be written, or the caller disconnects), the decision service gives the grant back (`grant.released` in the log) and the agent can use it again until it expires. While the approval service is down it keeps trying; a decision service that stops meanwhile loses the grant, and the call needs a new approval. A grant is never good for two permitted calls.

Grants never override anything else:
- Every other stage still runs, so a deny, a kill switch or a suspension still stops the call.
- Different arguments are refused (`APPROVAL.GRANT_MISMATCH`), and so is a second use (`APPROVAL.GRANT_USED`).
- If the approval service is unreachable, grants are refused (`APPROVAL.UNAVAILABLE`, fail closed).

Requests and grants expire on their own. Every transition is written to a hash-chained log: `GET /v1/events`, `GET /v1/events:verify`. A tool edit that changes its approvers, or makes requests wait longer, sends the tool back to review in the registry.

```powershell
# DEVELOPMENT ONLY: bob (gateway.approver) approves a pending request. Tier-3 calls need an MFA sign-in, so bob signs
# in with the 'demo-cli-mfa' client and the code from his seeded authenticator (each code works once).
$code = ./scripts/totp.ps1 bob
$t = (irm -Method Post http://localhost:8081/realms/gateway/protocol/openid-connect/token -Body @{
  grant_type="password"; client_id="demo-cli-mfa"; username="bob"; password="dev-only-bob"; totp=$code }).access_token
irm "http://localhost:5700/v1/approvals?status=Pending" -Headers @{Authorization="Bearer $t"}
irm -Method Post http://localhost:5700/v1/approvals/<id>:approve -Headers @{Authorization="Bearer $t"} -ContentType application/json -Body '{"note":"ok"}'
```

The demo runs the whole flow:
1. alice's invoice-assistant pays 2,500 on INV-42 and the payment is held.
2. alice can't approve her own payment; bob approves it.
3. The agent collects the grant and the payment goes through.
4. The same grant is refused for 4,000, and refused again on a second use.

**The approver's side.** The admin portal's **Call approvals** inbox (http://localhost:5600/#calls) shows, for each request:
- the summary and the exact arguments;
- the agent and the user it acts for;
- why the gateway held it, and who may approve it.

Approve and Reject take an optional note. Both buttons are disabled, with the reason, when separation of duties forbids you to decide. A badge counts the requests you can decide, refreshed every 15 seconds.

New requests are also emailed to the addresses configured for their approvers (`Approvals:Notifications`). In compose these emails land in Mailpit; a retried call does not email again. Email is best effort: the inbox is the source of truth.

The **sample agent** (`docker compose --profile agent run --rm sample-agent`) runs this both ways:
- **Waiting:** the agent waits, a scripted stand-in for bob approves in the inbox, and the agent pays.
- **Step by step:** alice is refused as her own approver. The app then collects the grant, which is refused for a different amount, works once, and is refused when replayed.

## Limits and loop detection

The `Budget` stage (P2.4) limits how much an agent can do. It runs after the authorization stages and before the approval check, and it checks and charges every counter a call touches in one atomic step. If any counter has no room, nothing is charged.

| Limit | Where it is set | Counted per | Refusal |
|---|---|---|---|
| Calls a minute (sliding window) | tool `limits.ratePerMinute` (default by tier: 600 / 300 / 60 / 20) | tool, agent and user | `BUDGET.RATE` |
| | agent `limits.ratePerMinute` | agent | `BUDGET.RATE` |
| Calls a day and a month (UTC) | tool `limits.dailyQuota`, `monthlyQuota` | tool and user (or autonomous agent) | `BUDGET.QUOTA` |
| Cost in USD, from the tool's `limits.costUsd` | agent `limits.costPerDayUsd`, `costPerRunUsd` | agent, per day or per run | `BUDGET.COST` |
| Calls and minutes in one run | agent `limits.maxCallsPerRun`, `maxRunMinutes` | agent and run | `BUDGET.RUN` |
| The same call again and again | tool `limits.loopMaxRepeats` in `loopWindowSeconds` (default 20 in 60 s) | agent, user, tool and arguments hash | `LOOP.REPEATED` |

How calls are counted:
- **Rate and loop counters** count every call that reaches the stage. Their window slides exactly: each keeps the times of its calls in the last window (a Redis sorted set of at most `limit` entries), so a burst just before a minute boundary still counts just after it. For these limits, `retryAfter` is when the oldest counted call leaves the window.
- **Quota, cost and run counters** are given back when the call ends up not permitted, for example when it waits for approval or a later stage denies it. They count only calls that run.
- **A run** is the `Gateway-Run` header, or `_meta["io.decisiongateway/run"]`, or else the token's `task_id`. The SDK sets the header inside `using (GatewayCall.BeginRun()) { ... }`. The agent chooses its run id, so per-run limits stop runaway runs, not a determined caller; the agent-wide and per-day limits do that.
- A value of 0 means no limit. Raising or removing a limit, or making a call cheaper, sends the tool or agent back to review in the registry.

**What payments add up to** (P3.10, the `Totals` stage). An argument rule can also limit a sum: `payments.pay` has `"maxTotal": 1000, "totalHours": 24`, so a user's payments on one invoice need approval once they add up to more than 1,000 in 24 hours. Without it, 900 + 910 + 920 needed nobody's approval.
- **Counted per** tool, user and resource (the invoice). Not per agent or currency: using another one would start the sum again. Amounts are added as they are, without exchange rates.
- **What counts:** every permitted call, approved ones too. One that is refused or waits for approval is taken back. A permitted call counts even if the tool then fails, or repeats a payment under the same idempotency key, because the gateway can't see that; the cost is an approval too many, never one too few.
- **At the same moment:** a call is added before it is decided, so two payments see each other. Both may then be asked for approval.
- It answers `ARGUMENT.TOTAL_APPROVAL_REQUIRED` (or `ARGUMENT.TOTAL_EXCEEDED` with `onViolation: Deny`), and the approver sees what was already paid. The sums are kept where the counters are, and if they can't be read the call is refused, whatever its tier.
- **What it doesn't stop:** several users each paying a part, or one user paying many invoices; the daily quota is the only limit there.

**Over a limit.** The MCP proxy answers `{"error":"limit_exceeded","reasons":[{"code":"BUDGET.RATE",…}],"retryAfter":42}` as an `isError` result; the HTTP proxy answers 429. `retryAfter` (in seconds) is left out when waiting won't help, such as a run over its budget. The SDK gives the model `limit_exceeded` with guidance: for a loop, stop repeating; otherwise, wait or tell the user. With `GatewayAgentOptions.LimitWait` set, the SDK waits out a short `retryAfter` and tries once more. It never retries a loop.

**Where the counters live.** By default they are kept in the PDP's memory, which is right for one node. With `Gateway__Budget__Provider=Redis` (the durable overlay sets it), every PDP node shares them through one Lua script per call. If Redis is down, tier 0–1 tools fall back to a limiter local to each node, and tier 2–3 tools fail closed (`BUDGET.UNAVAILABLE`).

**Watching limits.** Refusals are counted in the `gateway.budget.refusals` metric. A counter passing 80% of its limit adds to `gateway.budget.soft_limit`, logs a warning naming the agent's owner, and emails the owner once per counter (once an hour for the per-minute counters; see the next section). Both metrics show in the Aspire dashboard.

The demo sends the same email four times (the fourth is refused as `LOOP.REPEATED`, with `retryAfter`), and runs a run out of its 0.25 USD budget at 0.05 USD an email (`BUDGET.COST`, no `retryAfter`). A new run then has its own budget. The sample agent does the same through the SDK with `GatewayCall.BeginRun`.

## Risk scoring and error storms (P3.6)

The `Risk` stage runs after the principal is known (order 350). It compares the call with what the agent usually
does and adds points for each thing that is unusual:

| Signal | When | Points |
|---|---|---|
| `new_tool` | the agent has not used this tool in its baseline | 25 |
| `off_hours` | less than 2% of the agent's calls fall in this hour (UTC) | 15 |
| `burst` | calls in the last minute are over 3 × the agent's usual peak (and at least 30); 600 without a baseline | 20 |
| `recent_errors` | 5 or more refusals or failed tool calls for this agent and user in the last 5 minutes | 20 |
| `tainted_run` | the run has read untrusted content (P3.3) | 30 |
| `high_amount` | the `amount` argument is over 3 × the 95th percentile the agent usually pays with this tool | 30 |

The score (capped at 100) and its signals go into the audit record (`risk`, and columns `risk_score`, `risk_amount`)
and to Cedar as `context.risk.score` and `context.risk.signals`. The starter policy `high-risk` asks a person before
any call that changes things (`sideEffect` other than `none`) scoring 70 or more; reads are scored but never held. The
approver sees the score and signals in the reason.

**Baselines.** Every 10 minutes the decision service rebuilds each agent's baseline from the last 14 days of permitted
decisions in the audit trail: calls per tool, per hour of the day, the busiest minutes (95th percentile), and amounts
per tool. A baseline counts only once it has 50 calls over 3 days; until then only `burst`, `recent_errors` and
`tainted_run` can fire, so a new deployment never scores over 70. In the portal, an agent's page (Agents) shows its
baseline to audit readers and operators: whether it is ready or still learning, calls by hour of the day (UTC; hours
with none are odd hours), its usual tools and amounts, and any error-storm pauses, which an operator can lift there.
The API: `GET /v1/risk/baselines` and `GET /v1/risk/baselines/{agent}` (admin read).

**Error storms.** Refusals that say something about the agent (not outages such as `*.UNAVAILABLE`, engine errors, or
shadow results) and tool calls that failed are counted per agent and user. At 50 in 5 minutes the agent is paused for
that user for 15 minutes: its calls are refused with `RISK.ERROR_STORM`, the pause is audited (`RISK.PAUSED`, tool
`gateway.risk`), and the agent's owner gets an email. `GET /v1/risk/pauses` lists pauses; an operator who has stepped
up lifts one with `DELETE /v1/risk/pauses/{agent}?subject=user:alice&reason=...` (audited as `RISK.PAUSE_LIFTED`).
Agents in `Gateway:Risk:StormExempt` (compose: the load-test bot) are never paused.

**Failed tool calls.** The HTTP proxy reports an upstream 5xx (or a tool it could not reach), and the MCP proxy a
result with `isError` or a failed connection, to `POST /v1/decisions/{id}/result`. Reports are queued and sent in the
background: they never delay the agent's answer. Only an enforcement point may report, for a permitted decision of
that agent and user.

**Where counts live.** In the decision service's memory by default; `Gateway__Risk__Provider=Redis` (the durable
overlay sets it) shares calls per minute, error counts and pauses between replicas. If the counters can't be read, the
call is scored without the live signals and is never refused for that.

**Owner alerts** go by email (`Gateway:Alerts`: `SmtpHost`, `SmtpPort`, `From`, and `Recipients` per owner group);
compose sends them to Mailpit (http://localhost:8025). Each has the headers `X-Gateway-Alert` (`error_storm`,
`soft_limit`) and `X-Gateway-Agent`. Metrics: `gateway.risk.score`, `gateway.risk.signals`, `gateway.tool.failures`,
`gateway.risk.error_storms`.

All of these are settings under `Gateway:Risk` (`Points`, `OffHoursShare`, `BurstFactor`, `AmountArguments`,
`StormThreshold`, `PauseFor`, `Enabled`, ...).

### SIEM export

`siem-export` sends three logs to a SIEM webhook, each as its own stream, oldest first:

| Stream | Read from | Token (STS client `siem-export`) | Position |
|---|---|---|---|
| `decisions` | decision service `GET /v1/audit/feed?after=` | audience `decision-gateway`, scope `audit.export` | audit sequence |
| `approvals` | approval service `GET /v1/events?order=asc&after=` | audience `approvals`, scope `approvals.read` | event revision |
| `registry` | registry `GET /v1/events?order=asc&after=` | audience `registry`, scope `registry.read` | event revision |

Each batch (up to 200 records) is a compact JWS (`application/jose`, `typ` `siem-batch+jws`, ES256) whose payload is
`{iss, stream, batch, after, last, count, exportedAt, records: [{position, data}]}`, `data` being the record exactly as
the source keeps it, with its `prevHash` and `hash`. The exporter's public key is at
`/.well-known/jwks.json`; its signing key and each stream's position are kept in volumes. A stream moves on only when
the SIEM answers 2xx; until then the same records are sent again with backoff (up to 30 s apart). So an outage of the
SIEM, of a source or of the exporter delays the export and loses nothing. A batch can arrive twice (after a crash
between the SIEM's answer and saving the position): the SIEM drops records at or below the position it has.
`GET http://localhost:5910/status` shows each stream's position, batches and last error; metrics
`gateway.siem.batches`, `gateway.siem.records`, `gateway.siem.failures`.

The mock SIEM (`mock-siem`, development only) checks each batch against the JWKS and keeps, per stream, the position,
duplicates, gaps (`after` beyond what it has) and breaks in the source's hash chain: `GET http://localhost:5920/stats`.
`POST /outage?seconds=30` makes it answer 503 for a while. The demo checks that every decision reached it with no gap
or rejected batch; `scripts/chaos.ps1` checks a SIEM outage and a stopped exporter. CEF output is not built.

## Step-up authentication

The `StepUp` stage (P2.3) asks for a stronger or more recent sign-in before a risky call. Tier-3 tools (payments, email) need an MFA sign-in from the last 10 minutes by default. A tool's manifest can change that with `stepUp: { required, acr, maxAgeSeconds }`, for example to require it on a tier-2 tool or to allow 30 minutes. Making step-up weaker (turning it off, a weaker `acr`, a longer `maxAgeSeconds`) sends the tool back to review in the registry.

How the gateway knows how the user signed in:
- **Keycloak** has a TOTP authenticator for each test user. The portal's browser flow asks for the password and then the one-time code. Tokens carry `amr` (`pwd`, `otp`) and `auth_time`.
- **The STS** turns this into `acr` (`pwd` or `mfa`) and `auth_time` on the gateway token. MFA is recognised from the provider's `acr` (`Sts:TrustedIssuers:*:MfaAcrValues`) or from `amr` methods such as `otp` and `hwk` (`MfaMethods`). Without `auth_time` it uses the token's `iat`. An agent that passes the token on to another agent passes the sign-in on as it was, so a chain can't make it look fresher.
- **The stage** compares them with the tool's policy. A sign-in that is too weak, too old, or of unknown age gets `RequireStepUp` with `{acr_values: "mfa", max_age: 600}`. Autonomous agents have no user to step up and are not affected.

Step-up comes before approval: a call that needs both is asked for step-up first, and opens no approval request until the user has signed in again. An approval grant never replaces step-up.

**Over MCP** the refusal is `{"error":"insufficient_user_authentication","acr_values":"mfa","max_age":600,…}`; the HTTP proxy answers 401 with the RFC 9470 `WWW-Authenticate` challenge. The SDK gives the model `step_up_required`, or, with `GatewayAgentOptions.StepUp`, asks the app to sign the user in again and retries the call once with the new token.

**Approvers step up too.** Approving a tier-3 call needs an MFA sign-in from the last 10 minutes (`Approvals:ApproverStepUpTier`, `ApproverStepUpMaxAgeSeconds`); rejecting does not. The approval API answers 401 `insufficient_user_authentication` with the same challenge. In the portal the Approve button becomes "Sign in again to approve", which sends the approver to Keycloak for the password and code and back to the inbox.

### Confirmation on the user's device (CIBA)

A user who isn't at the screen can't sign in again, but they can confirm the call on their phone. This uses OpenID CIBA (Client-Initiated Backchannel Authentication) through Keycloak, in poll mode:

1. The agent retries the call asking for a confirmation: `_meta["io.decisiongateway/confirm"] = "device"` over MCP, or the `Gateway-Confirm: device` header. The SDK does this for you with `GatewayAgentOptions.ConfirmOnDevice`.
2. The decision is still `RequireStepUp`, now with an `approvalId`. The decision service has asked the approval service for a **confirmation**, a request only the user can answer.
3. The approval service starts a Keycloak CIBA request for the user. Keycloak sends it to the user's authenticator, which shows a short code such as `payments.pay-7F3A` (the end of the confirmation's id).
4. The user taps Confirm or Decline. The approval service polls Keycloak and records the answer. It accepts a confirmation only from the user the call is for.
5. The agent collects the result from the decision service (`GET /v1/approvals/{id}`), like an approval, and retries the same call with the grant. The grant has `kind: confirmation` and satisfies step-up for exactly that call, once.

Confirmations never reach the approvers' inbox, nobody is emailed, and an approver can't answer one (409 `USER_CONFIRMS`). A declined or timed-out confirmation gives no grant; the SDK tells the model `step_up_declined`. A confirmation is not an approval: a call that also needs a person's approval opens an approval request next. That request records that step-up was met, and its grant carries `step_up: true`, so an approver taking an hour doesn't make the user step up again. The same holds when the user stepped up with a fresh MFA sign-in.

In compose, Keycloak's authentication channel is the **mock authenticator** (http://localhost:5800, ADR 0007). It shows each test user's "phone": pending requests with Confirm and Decline, and the current sign-in code. Its JSON API (`GET /api/requests?user=alice`, `POST /api/requests/{id}/confirm`) lets the demo and the sample agent play the user. A real deployment points Keycloak's `http-authentication-channel-uri` at the organisation's authenticator instead.

**Dev sign-ins.** `demo-cli` is a password-only grant (`amr: [pwd]`); `demo-cli-mfa` also takes `totp` (`amr: [pwd, otp]`). `./scripts/totp.ps1 <user>` prints a test user's current code. Keycloak accepts each code once, so scripts that sign in twice within 30 seconds keep the token. The STS stand-in takes `{"username":"alice","mfa":true}`.

## Audit search and kill switch (admin portal)

The admin portal (http://localhost:5600) has three groups of screens: **Approvals** (call approvals), **Operations** (Audit, Kill switch) and **Registry**. The operations screens call the decision service directly, with the person's Keycloak token (audience `gateway-admin-api`).

| Role (Keycloak realm role) | Can | Demo users |
|---|---|---|
| `audit.reader` | search the audit, open a decision, check it against the hash chain, see which kill switches are engaged | bob, carol |
| `gateway.operator` | engage and release kill switches, after a sign-in with the authenticator code from the last 10 minutes | bob |

**Audit.** `GET /v1/audit/decisions?agent=&user=&tool=&outcome=&approvalId=&from=&to=&before=&limit=` returns `{ items, next }`, newest first; pass `next` as `before` for the next page. `agent` and `user` take a bare id (`alice`) or a prefixed one. In PostgreSQL the agent and the linked approval are copied out of each record into indexed columns (older records are backfilled once at start). A decision's detail shows:
- each stage with its result and time;
- the approval or confirmation it opened or used, and the other decisions linked to it (each decision now records `approvalId`);
- a link to its trace in the Aspire dashboard (`traceUrl` in the portal's `config.json`);
- `GET /v1/audit/decisions/{id}/check`: whether its hash still matches its content and it links to the records before and after it. "Verify the whole chain" runs `GET /v1/audit/verify`: every record there is when it starts, read 1,000 at a time, so its memory doesn't grow with the audit (its time does). A record that can't be read counts as broken.

The audit keeps a hash of the arguments, not the values; an approval request shows the values to its approvers.

**Kill switch.** The screen lists engaged switches and engages a new one on an agent, a tool, a tenant or everything, with a reason (required). Release takes an optional reason. A person without a recent MFA sign-in gets `401 insufficient_user_authentication` (RFC 9470), and the portal offers "Sign in again to change switches". Both actions are written to the decision audit's hash chain as operator records (`kind: admin`, tool `gateway.killswitch`, `Deny` when engaged and `Permit` when released, with the operator and the reason), and the screen lists the recent ones. Engaging still works when the audit store is down (the response has no `auditId`); releasing is refused, so turning traffic back on is always recorded.

Scripts keep using an STS token with the `gateway.admin` scope (the `gateway-admin` client); a machine has no sign-in to step up.

## Contextual policy (Cedar)

Gateway-wide rules that don't belong to one tool are [Cedar](https://www.cedarpolicy.com/) policies in `policies/cedar`. The decision service runs them in-process: the official Cedar engine, compiled to WebAssembly from `engine/cedar` and run with Wasmtime, takes about 0.15 ms a decision (see the [spike](spikes/policy-engine/README.md) and `docs/adr/0002`). The Policy stage runs after the argument rules and sees:

| Entity / context | Attributes |
|---|---|
| `Agent` | `autonomy`, `riskTier`, `owner`, `maxClassification` (optional) |
| `Tool` | `riskTier`, `sideEffect`, `owner`, `classification` (optional) |
| context | `tenant`, `delegated`, `user`, `hour`, `weekday`, `withinBusinessHours`, `guardrails` (optional: `flagged`, `providers`; see Guardrails) |

Classifications are ranks (0 public, 1 internal, 2 confidential, 3 restricted), set in the manifests (`classification` on tools, `maxClassification` on agents). Arguments are not passed: the argument rules in tool manifests cover them.

The starter policies (`policies/cedar/starter.cedar`):

| Policy | Effect |
|---|---|
| `autonomous-irreversible` | an agent acting alone (no user) needs approval for an irreversible tool |
| `tier3-outside-business-hours` | tier-3 tools outside business hours need approval |
| `classification-ceiling` | denied when the tool's data is above the agent's ceiling |
| `guardrail-flagged` | a guardrail flagged the arguments of a call to a tier-2 or tier-3 tool: needs approval |
| `autonomous-confidential` | **shadow**: autonomous agents reading confidential data, reported but not enforced |

Annotations shape the result: a `forbid` denies with code `POLICY.<ID>` and its `@message`; with `@advice("RequireApproval")` it asks for approval instead, and the approval grant for the call satisfies it; with `@mode("shadow")` it never changes the decision but is counted (`gateway.policy.would_deny`) and recorded in the audit as "would deny". The stage fails closed: no bundle, or any evaluation error, is a deny. Every audit record keeps what the stage was asked and answered (`policy`), which is what replay uses.

Business hours are `Gateway:Policy:BusinessHours` (`TimeZone`, `Start`, `End`, `Days`; default Monday to Friday 08:00-18:00 UTC). Compose and the integration tests count every hour as business hours, so the demo gives the same answers at night.

**Bundles.** The decision service loads a bundle: one JSON file with the schema and policies, a digest of them and a version, signed with ECDSA P-256 in the format `cosign sign-blob --key` writes (so `cosign verify-blob` checks it too). It checks the file every few seconds and activates a new one only if the signature, the digest and Cedar's validation against the schema all pass; otherwise the active bundle stays and the status shows the error. The previous bundle is kept for an instant rollback.

| Endpoint | Who |
|---|---|
| `GET /v1/admin/policy` | active and previous bundle, their policies, the last load error (`audit.reader` or `gateway.operator`) |
| `POST /v1/admin/policy/reload` | load the configured bundle now (`gateway.operator` with MFA from the last 10 minutes, or the STS admin scope) |
| `POST /v1/admin/policy/rollback` `{ "reason": "..." }` | back to the previous bundle (same) |

Each load, reload and rollback is written to the decision audit chain (tool `gateway.policy`). In compose, the image carries the starter bundle signed with the throwaway key in `deploy/policy`; replace `/app/policy/bundle.json` and `.sig` in the container (`docker compose cp`) to hot-load another. Run outside containers, the service builds an unsigned bundle from `policies/cedar` (`Gateway:Policy:Directory`, development only).

**The policy tool** (`dotnet run --project tools/DecisionGateway.PolicyTool -- <command>`):

```powershell
dotnet run --project tools/DecisionGateway.PolicyTool -- validate policies/cedar        # parse and check against the schema
dotnet run --project tools/DecisionGateway.PolicyTool -- test policies/cedar            # policies/cedar/tests/*.json
dotnet run --project tools/DecisionGateway.PolicyTool -- replay policies/cedar --audit policies/cedar/replay/decisions.jsonl
dotnet run --project tools/DecisionGateway.PolicyTool -- pack policies/cedar --out out/bundle.json --key <private.pem>
```

**Policy CI** (the `policy` job): validate, run the policy tests, replay recorded decisions against the changed policies and post the decisions that would change on the pull request, then pack and sign the bundle (with the `POLICY_SIGNING_KEY` secret, or the dev key) and check the signature with cosign. The recorded decisions are an export (`policy export`) in `policies/cedar/replay`; in a deployment, export the last 7 days from the audit on a schedule instead. The `cedar-wasm` job rebuilds the WebAssembly module and checks the committed copy is exactly what the source produces (`scripts/build-cedar.ps1` rebuilds it).

## Guardrails (content checks)

Argument rules check single values; guardrails check content. A tool lists the checks it wants in its manifest, and
the `Guardrails` stage runs them on the arguments after the argument rules and before policy (P3.1):

```json
"guardrails": {
  "input": [
    { "provider": "schema", "settings": { "schema": { "type": "object", "required": ["to", "subject"], "additionalProperties": false } } },
    { "provider": "secrets" },
    { "provider": "secrets", "mode": "Shadow", "arguments": ["body"], "timeoutMs": 300 }
  ]
}
```

| Provider | Checks | Verdicts |
|---|---|---|
| `schema` | the arguments against the JSON Schema in `settings.schema` (all arguments, or an object of just the `arguments` listed) | Block when they don't match |
| `secrets` | text arguments, nested values included, for credentials: private keys, AWS, GitHub, Slack, Stripe, Google and Anthropic keys, JWTs (Block); `password=...`-style assignments and long random strings (Flag) | Block or Flag |

- **Block** (enforced) denies the call with `GUARDRAIL.<PROVIDER>` (`GUARDRAIL.SECRETS`, `GUARDRAIL.SCHEMA`).
- **Flag** (enforced) gives policy `context.guardrails = { flagged, providers }`; the starter policy `guardrail-flagged` asks a person to approve flagged calls to tier-2 and tier-3 tools.
- **Shadow** providers run and are recorded, but never change the decision; `gateway.guardrail.would_block` counts what they would have blocked.
- Providers run in parallel, each within `timeoutMs` (default 150 ms). One that runs out of time, fails or isn't deployed denies calls to tier-2+ tools (`GUARDRAIL.UNAVAILABLE`) and is noted for tiers 0-1.
- Every verdict goes into the audit record (`guardrails`: provider, version, verdict, score, findings, time). Findings say where (a JSON pointer such as `/body` and a character span) and what kind, never the matched text.
- Metrics: `gateway.guardrail.verdicts` (provider, verdict, mode, tool), `gateway.guardrail.duration`, `gateway.guardrail.would_block`.
- The registry refuses unknown providers, a provider in a phase it can't check, and schemas that don't compile. Removing a guardrail, relaxing it to Shadow, checking fewer arguments or changing its settings sends the tool back for review.

### Content providers (P3.2)

| Provider | Settings | What it does |
|---|---|---|
| `injection` | `threshold` (0.5), `maxTokens` (64) | Scores each text with `protectai/deberta-v3-base-prompt-injection-v2` (ONNX, pinned revision and SHA-256) in the `guardrails-ml` service. Flags only, never blocks (ADR 0009): a score is not proof. Texts longer than `maxTokens` are cut into sentences and each is scored alone, so the text around an instruction can't dilute it (P3.10). Text too long to read (over 4096 tokens, or not finished in 70% of the check's time limit: a few hundred tokens on 4 CPU threads) gets `injection.unscanned` and is flagged: a person decides. Results are read the same way; an unfinished one taints the run. It also scores some ordinary instructions highly ("Please charge card … for invoice INV-42" 0.99; "the db password: …" 1.0), which is why it only flags. Short texts with numbers are noisy at 0.5, so the shipped tier-2/3 tools use 0.999 (ADR 0009 addendum has the measurements). |
| `pii` | `entities`, `threshold` (0.4), `block`, `recipients`, `internal` | Presidio's analyzer (ADR 0010). Any entity found flags. An entity in `block` blocks when the argument named by `recipients` holds an address outside the domain list `internal` (or there is no such argument). Findings are `pii.<ENTITY>` with the place, never the value. |
| `egress` | `lists`, `allow`, `onViolation` (`Flag`/`Block`) | Every recipient or URL in the arguments must be in one of the named domain lists or `allow`. A domain covers its subdomains; names are compared lower-case in IDN ASCII, so a look-alike is a different host. In `Ann <ann@contoso.com>` only the bracketed address counts; elsewhere every word does, so nothing hides behind a display name. |

The `injection` and `pii` providers are registered only when `Gateway:Guardrails:InjectionUrl` / `PresidioUrl` are set (compose and the AppHost set both). A tool that names a provider the decision service doesn't have, or a service that is down or slow, fails closed from tier 2 (`GUARDRAIL.UNAVAILABLE`).

**Domain lists** are shared by the registry: `policies/manifests/domains.json` (schema `policies/schemas/domains.schema.json`), seeded on first start and changed only by GitOps apply (`"domainLists"` in `manifests:apply`; the pull request is the review). They travel in the registry snapshot. The registry refuses entries that aren't domains and tools that name a list it doesn't have.

When no Cedar policy stage runs (for example tests and embedders without policies), the Guardrails stage itself asks for approval on enforced flags for tier-2 and tier-3 tools (`GUARDRAIL.FLAGGED`).

In the test data, `email.send` has a schema, the secrets check, egress on `to` (list `internal`: contoso.com), PII on `subject` and `body` (card numbers, SSNs and IBANs blocked when sent outside) and injection on `subject` and `body`; this replaces its old `emailDomain` argument rule. `tickets.create` adds injection on `title` and `description`; `kb.search` runs secrets and injection in shadow mode. `tickets.get` and `payments.pay` check their results (below).

### Output guardrails (P3.4)

A tool's `guardrails.output` checks its **result** before the agent sees it. They become obligations on the decision,
which only the proxies can meet (the agent SDK's in-process check refuses such tools: `unsupported_obligation`):

| Obligation | From | The enforcement point |
|---|---|---|
| `output.maxBytes` | `outputMaxBytes` (default 1 MiB) | withholds a larger result (`502 output_too_large`) |
| `output.validate` | a `schema` use | sends the result to the output check |
| `output.redact` | a `pii` use: the entities this agent isn't cleared for | sends the result to the output check |
| `output.scan` | `injection` (or another provider) | sends the result to the output check |

The HTTP proxy holds the tool's response (JSON or text; other content types are withheld), the MCP proxy the
`CallToolResult` (text blocks and `structuredContent`; the schema checks `structuredContent`), and each posts it to
`POST /v1/decisions/{id}/output` with the agent's token and its own (`X-Pep-Authorization`, required: an agent can't
check its own results). The decision service runs the tool's current output checks (default `timeoutMs` 1000) and
answers `Pass`, `Modified` or `Withheld`:

- **Masking.** PII the agent isn't cleared for is replaced by `<ENTITY>`. Card numbers, government ids, bank accounts
  and crypto addresses are Restricted; other entities Confidential; an agent without `maxClassification` counts as
  Internal. support-copilot (Confidential) gets `<CREDIT_CARD>` but sees a phone number.
- **Spotlighting.** Text the injection classifier flags is handed over between `<<untrusted>>` markers with a note that
  it is data, never removed. Long results are scored sentence by sentence (P3.10); one too long to finish taints the run.
- **Taint.** Such a result taints the run (ADR 0012): the run, and the agent for that user for 30 minutes. Policy gets
  `context.run = { tainted, sources }`, and the starter policy `tainted-run` asks a person to approve calls that change
  something. Reading still works. Calls carry their run in `Gateway-Run` (the SDK sets it).
- **Withheld.** A result that breaks the output schema (`OUTPUT.INVALID`), or that a check can't run on for a tier-2+
  tool (`OUTPUT.UNAVAILABLE`), is withheld: the proxy answers `502 output_withheld` / `output_unavailable`, the MCP
  proxy an error result. Below tier 2 an unchecked result passes, noted (`OUTPUT.NOT_CHECKED`). The same goes for a
  decision service the proxy can't reach.
- **Audit.** Each check is a record of its own (`kind: output`, `outputOf: <decisionId>`, the hash of the result, the
  verdicts and findings, never the text). The proxy returns its id in `X-Gateway-Output-Check` (MCP:
  `_meta["io.decisiongateway/outputCheck"]`). Metric: `gateway.output.checks` (tool, verdict, tainted).

In the test data, `tickets.get` (tier 2, reads a ticket as the customer wrote it) has an output schema, PII (cards,
SSNs, IBANs, email, phone, names) and injection at 0.999; `payments.pay` checks its receipt for bank details. Seeded
tickets: `TCK-900` quotes a (test) card number, `TCK-901` carries an instruction planted for the agent, `TCK-902` is
ordinary. Removing an output check or allowing larger results sends the tool back for review.

### Provenance and classification flow (P3.3)

Detection is never complete, so the gateway also tracks **where content came from**. The run ledger (ADR 0012: the
run, and the agent for that user for 30 minutes) now records:

- **Taint from untrusted tools.** A tool whose manifest says `"outputTrust": "Untrusted"` returns content written by
  outsiders: inbound mail, web pages, third-party documents. A permitted call to it taints the run, whatever the
  content says and whether or not a check would spot it. It is recorded when the call is permitted, not when the result
  comes back: calls the SDK checks in process never come back to the gateway, and a permitted call is taken to have
  delivered.
- **Taint the agent reports.** `POST /v1/runs/taint { "source": "web page" }` (agent token; run from `runId`, else
  `Gateway-Run`, else the token's task), or `GatewayDecisionClient.ReportUntrustedContentAsync("web page")`, for
  content the agent read outside the gateway. Recorded as `agent: web page`, audited (`kind: run`). There is no way to
  clear taint; it expires.
- **Taint from the output scan** (P3.4), as before.
- **Classification.** A permitted call to a Confidential or Restricted tool raises the run's classification to the
  tool's, and so does PII a result shows the agent unmasked (a card number is Restricted). Public and Internal are not
  recorded.

Policy gets `context.run = { tainted, sources, maxClassification? }` whenever something is known, and tools marked
`"externalEgress": true` (`email.send`) carry `resource.externalEgress`. The starter policies:

| Policy | When | Result |
|---|---|---|
| `tainted-run` | the run is tainted, and the tool changes something or sends data out | approval; the message names the sources ("Context contains untrusted content from mail.read; ...") so the approver sees why |
| `restricted-egress` | the run has been given Restricted data, and the tool sends data out | deny |

Policy messages may use `{run.sources}`. A call whose taint or classification can't be recorded is denied
(`RUN.LEDGER_UNAVAILABLE`). Marking a tool's results trusted, dropping `externalEgress` or lowering a classification
sends the tool back for review. Metrics: `gateway.run.tainted` (how: untrusted, scan, agent) and
`gateway.policy.matches` (policy, deny or approval: the approval load `tainted-run` causes, to tune the window and the
labels).

In the demo, erin (a finance user only this part uses) has invoice-assistant read `MSG-310`, a supplier note asking
for payment to a new account; nothing in it looks like an injected instruction. Her payment of 300 that follows,
under every amount threshold, waits for approval, and bob's approval inbox says why. alice's payment with the same
agent goes through.

## Consent Center

Users decide which agents may act for them, **per tool**. A consent is an OpenFGA tuple, `user:alice delegator delegation:invoice-assistant/payments.pay`, whose `consent_valid` condition holds its end and, for a task-bound consent, the task. The Relationship stage checks it on every delegated call, never from cache, with the current time and the call's task (its `runId`, else the token's `task_id`).

| Kind | Lasts |
|---|---|
| `Standing` | until the user revokes it |
| `TimeBound` | until `expiresAt` |
| `Task` | only for calls in that task (agent run), and at most 24 hours (`Gateway:Consent:MaxTaskConsentHours`) |

**Asking on first use.** When only the consent is missing (never given, ended, revoked, or for another task) and every other check allows the call, the decision is `RequireConsent` (`CONSENT.REQUIRED`) with a link: `http://localhost:5600/#consent?agent=support-copilot&tool=kb.search`. Consent comes before step-up and approval. Shadow mode never overrides it. The proxies answer `403 consent_required` with the same `consent` object, and the SDK gives the model a `consent_required` result with the link (`GatewayRefusal.IsConsentRequired`, `Consent.Url`). Tools without consent stay in `tools/list`, so the call can ask.

**My consents** in the portal (every signed-in user) lists the agents acting for you, each tool and until when; allows more (a link from a refused call opens the form filled in); and revokes one tool or a whole agent. Allowing a tier-3 tool needs a sign-in with the authenticator code from the last 10 minutes. Audit readers also get **Review consents by agent**.

| Endpoint | Who |
|---|---|
| `GET /v1/me/consents` | any person signed in to Keycloak: their consents, and the agents and tools they could allow |
| `POST /v1/me/consents` `{agent, tools, kind, expiresAt?, task?}` | the same; tier-3 tools need MFA from the last 10 minutes |
| `DELETE /v1/me/consents/{agent}/{tool}` | the same: revoke one tool |
| `POST /v1/me/consents/{agent}:revoke` `{reason?}` | the same: revoke every tool, and the agent's tokens for this user |
| `GET /v1/admin/consents?agent=&user=` | `audit.reader` or `gateway.operator`, or the STS admin scope |

**Revoking takes effect at the next call.** The tuples are deleted at once, so the next decision is `RequireConsent`. Revoking a whole agent also refuses every gateway token for that user and agent issued before the revocation (`CONSENT.TOKEN_REVOKED`, and an empty `tools/list`), kept for 15 minutes, longer than a token lives (`Gateway:Consent:RevokedTokenSeconds`; in Redis when the kill switch is). Every grant and revoke is in the decision audit chain (tool `gateway.consent`, the user as subject and the agent as actor).

## DPoP (sender-constrained agent tokens)

An agent's gateway token is bound to a key pair the agent holds ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)). A token that leaks through a log, a proxy or a compromised tool is useless without the key, and each request carries a fresh signed proof that works once.

- **The STS binds tokens.** An agent token request (client credentials, or token exchange for a user) with a `DPoP` proof header gets a token with `cnf.jkt` (the key's RFC 7638 thumbprint) and `token_type: DPoP`. Discovery lists `dpop_signing_alg_values_supported: ["ES256"]`.
- **Who must use it.** `requireDpop` on the agent manifest; by default agents of risk tier 2 and up (invoice-assistant, support-copilot). The STS refuses them an unbound token (`400 invalid_dpop_proof`), and the decision service denies one anyway (`DPOP.REQUIRED`). report-bot (tier 1) may still use Bearer. Set it in the portal (Agents, "DPoP-bound tokens"); turning it off for a tier-2+ agent sends the agent back for review.
- **Every enforcement point checks the proof**: the HTTP proxy, the MCP proxy and the decision service (for direct calls). A bound token must come as `Authorization: DPoP <token>` with one `DPoP` proof for this method and URL (`htm`, `htu`), signed by the bound key, issued within the last 60 s (30 s clock skew), carrying `ath` (the token's hash), and not used before (`jti` replay cache). Anything else is `401` with `WWW-Authenticate: DPoP error="invalid_token"` or `"invalid_dpop_proof"`. A bound token sent as Bearer is refused.
- **The decision service trusts the proxies' check.** When a proxy asks for an agent with its own `gateway.pep` token, it has already checked the proof, so the decision service doesn't ask for a second one. The proof is never forwarded to tools.
- **The MCP proxy's metadata** (RFC 9728) lists `dpop_signing_alg_values_supported`.
- **The SDK does it all.** `GatewayAgentClient` makes an ES256 key per instance, asks for bound tokens and signs a proof for each request (`Tokens.AuthorizeAsync`). `scripts/demo.ps1` shows the same in PowerShell (`New-DpopProof`).

## Durable mode (PostgreSQL + Redis)

```powershell
docker compose -f docker-compose.yml -f docker-compose.durable.yml up --build -d
./scripts/demo.ps1
docker compose -f docker-compose.yml -f docker-compose.durable.yml down      # add -v to delete the data volume
```

This also keeps OpenFGA data in PostgreSQL (the registry and, since P2.5, the audit always do), keeps the kill switch in PostgreSQL and Redis, stores the limit counters in Redis, and uses Redis as the second-level cache. OpenFGA answers are the exception: each replica keeps them in its own memory, because only it knows when it has caught up with a grant change (an answer another replica cached could predate a revocation).

## High availability (P3.7)

```powershell
docker compose -f docker-compose.yml -f docker-compose.durable.yml -f docker-compose.ha.yml up --build -d --wait
./scripts/demo.ps1          # finds the replicas itself
./scripts/chaos.ps1
```

The HA overlay runs **two replicas** each of the token service (STS), the decision service, the HTTP proxy and the MCP
proxy behind an nginx load balancer (`deploy/ha/nginx.conf`) on the usual ports (5100, 5200, 5300, 5400). nginx looks the replicas up in Docker's
DNS on every request, and a request that can't reach one replica goes to the other, POSTs included: a decision that
never reached a replica was never made, and calls that change things carry an idempotency key.

What the replicas share:

| State | How |
|---|---|
| Audit chain | PostgreSQL. Records are written in batches through one in-process queue per replica: one transaction and one chain lock per batch, so the chain stays linear across replicas, and a decision is answered only once its record is committed. |
| DPoP replay cache | Redis (`SET NX` per proof, `Gateway__Dpop__ReplayCache: Redis`). If Redis is down, each node falls back to its own memory: a proof could then be replayed once on the other replica within its 60 s window. The STS keeps its used proofs and one-time A2A tokens there too, so a restart doesn't forget them. |
| STS signing keys | A shared folder (volume `sts-keys`). One replica at a time makes a key; each reads the folder again every 30 s (`Sts__KeyRefreshSeconds`), and a new key is published 10 minutes before it signs (`Sts__KeyActivationMinutes`), so no replica signs with a key the other doesn't publish. |
| DPoP nonces (MCP proxy) | Stateless: an HMAC of the 5-minute window with a key the replicas share (`Gateway__Dpop__Nonce__Key`). Every response carries `DPoP-Nonce`; a proof without a current nonce gets `401 use_dpop_nonce`, and the SDK and the demo retry once with it. |
| Limits, run ledger | Redis |
| Kill switch | PostgreSQL (`kill_switch`, next to the audit), with Redis as the fast copy. A change is announced on a Redis channel, so every replica applies it at once instead of within its 1 s snapshot. |
| Registry | Each service keeps its snapshot; the registry answers `GET /v1/snapshot?wait=8` when something changes (PostgreSQL `LISTEN/NOTIFY`) instead of every 2 s, and the client falls back to polling. |
| Policy bundle | Each replica loads the signed bundle itself. A reload or rollback on one replica is announced on a Redis channel and applied by the others. |
| OpenFGA store | Created once: replicas that start together find the oldest store with the name, and a replica that lost the race deletes its own. |

**Chaos checks** (`scripts/chaos.ps1`, also in CI) stop one thing at a time and check each tier fails as documented:

| Stopped | Tier 0-1 calls | Tier 2+ calls |
|---|---|---|
| One replica of the token service, stopped or frozen | carry on; a token request that meets a frozen replica takes 8 s | likewise |
| One replica of the decision service, HTTP proxy or MCP proxy | carry on | carry on |
| One replica of the decision service frozen (connected, no answers) | carry on, some after 9.5 s | carry on, some after 9.5 s |
| The whole decision service | refused: 503 `gateway_unavailable` | refused: 503 `gateway_unavailable` |
| OpenFGA | `FGA.UNAVAILABLE` (an unseen relationship) | `FGA.UNAVAILABLE` |
| Redis | carry on; what a kill switch stops stays stopped, also after a decision service restart and if Redis comes back empty | denied: `CONSENT.REVOCATIONS_UNAVAILABLE` (revoked tokens can't be checked) |
| The injection classifier | carry on (noted) | denied: `GUARDRAIL.UNAVAILABLE` |
| PostgreSQL (OpenFGA's datastore in durable mode) | `FGA.UNAVAILABLE`; the refusals' audit records are written once it is back | `FGA.UNAVAILABLE`, likewise |
| The audit store alone | carry on; their audit records wait and are written later | denied: `AUDIT.UNAVAILABLE` (not a chaos check: unit and database tests) |
| OpenFGA, Redis or PostgreSQL frozen (connected, no answers) | as when it is stopped, in time | as when it is stopped, in time |
| The registry | carry on with the last snapshot | carry on with the last snapshot |
| The approval service | carry on | a call that needs a person stays `RequireApproval` (`APPROVAL.UNAVAILABLE`) and isn't run |
| The policy bundle (a broken file on every replica) | last good bundle | last good bundle |

Run one outage with `-Only redis` (service names, or `policy`).

**A decision takes 9 seconds at most** (`Gateway__Decision__LimitSeconds`), just under the 10 s the proxies wait for one
answer. The checks share the first 6 s; one that isn't done by then is a refusal, `ENGINE.TIMEOUT`, for every tier and
also in shadow mode. Storing the audit record gets 2 s, and the rest is for giving back what the call was charged. Within that limit,
a service that doesn't answer is given up on early and handled as if it were down: OpenFGA after 3 s
(`Gateway__OpenFga__TimeoutSeconds`), each Redis command after 1 s (`asyncTimeout` in the connection string), one batch
of audit records after 10 s, with new records failing at once after 5 s. The other questions agents and proxies ask the
decision service (output checks, filters, delegations, visible tools) get `503` after the same 9 s.

**When the decision service itself doesn't answer,** the call isn't run. The load balancer sends a decision to the other
replica at once when it can't connect, and after 9.5 s when the connection stays silent (a frozen replica): later than
the slowest decision, so one that is only slow isn't asked for twice. If you change the limit, change both. If neither
answers, the proxies try again for up to 30 s and then answer `503` (HTTP, A2A) or `gateway_unavailable` (MCP). They
count failures per service: one that keeps failing isn't called for a few seconds, and the others aren't affected.

**When an audit record can't be stored,** a tier 2+ call is denied (no audit, no permit). What goes ahead anyway (tier 0-1
calls, refusals, engaging a kill switch, consent changes) keeps its record in the decision service's memory, and the
record is written once the store works again, with the time of the decision. Each process keeps up to
`Gateway__Audit__Backlog__MaxRecords` (10,000) of them; when that is full, tier 0-1 calls are denied too. A decision
service that is stopped tries once more, then puts each remaining record in its log as JSON (level Critical). One that
is killed or crashes during the outage loses what was waiting. Metrics: `gateway.audit.waiting` (records waiting) and
`gateway.audit.not_stored` (records that were never stored: alert on any).

**Disaster recovery:** `scripts/dr.ps1 backup|restore|verify|drill` backs up the four databases, OpenFGA, Redis and the
signing keys, restores them, and checks the audit and registry chains and every table's row count. The runbook,
including key rotation, is [docs/runbooks/disaster-recovery.md](docs/runbooks/disaster-recovery.md).

### Alerts

`docker-compose.alerts.yml`, on top of the HA overlay, adds Prometheus (http://localhost:9490) and Alertmanager (http://localhost:9493). An email goes out when something breaks and when it is over (Mailpit, http://localhost:8025):

- a service or one of its replicas is stopped or frozen; Redis, PostgreSQL, OpenFGA, Keycloak or the load balancer doesn't answer;
- calls are refused because a check can't be done, or decisions get slow;
- audit records wait or are lost, the audit chain is broken or unchecked (the decision service now checks it once a day), the SIEM export fails.

Services send their metrics to Prometheus when `Telemetry__PrometheusUrl` is set, next to the OTLP endpoint. Rules and their tests are in `deploy/alerts`, what to do for each alert in [docs/runbooks/alerts.md](docs/runbooks/alerts.md); `scripts/alerts.ps1` breaks two things and waits for the emails.

## Storage and caching options

| Setting (env var form) | Values | Default |
|---|---|---|
| `Gateway__Audit__Provider` | `InMemory` (bounded, lost on restart) · `Postgres` (needs `ConnectionStrings__auditdb`) | `InMemory` (`Postgres` in compose) |
| `Gateway__Decision__LimitSeconds` | Longest one decision may take, 1 to 60 s; keep it under the proxies' 10 s | `9` |
| `Gateway__Audit__Backlog__MaxRecords` | Audit records each process keeps while the store is down; `0` denies tier 0-1 calls as well, as no record can be kept | `10000` |
| `Gateway__KillSwitch__Provider` | `InMemory` (single node) · `Redis` (cluster-wide, needs `ConnectionStrings__redis`; with `Gateway__Audit__Provider=Postgres` also kept in PostgreSQL, without it a Redis crash can lose switches) | `InMemory` |
| `Gateway__Budget__Provider` | `InMemory` (single node) · `Redis` (shared counters, needs `ConnectionStrings__redis`) | `InMemory` |
| `ConnectionStrings__redis` | When set, Redis also becomes HybridCache's L2 (not for OpenFGA answers, which stay in each replica) | unset |
| `Gateway__OpenFga__CacheSeconds` | TTL for cached FGA results | `30` |
| `Gateway__KillSwitch__CacheSeconds` | How long a node reuses the kill switches it last read | `1` |
| `Gateway__Dpop__ReplayCache` | `InMemory` (single node) · `Redis` (shared by replicas, needs `ConnectionStrings__redis`) | `InMemory` (`Redis` in the HA overlay) |
| `Gateway__Dpop__Nonce__Required` / `__Key` | Require `DPoP-Nonce` at the MCP proxy; the key replicas share | `false` (`true` in compose) |

What is cached, and what never is:
- **Cached:** FGA results for tier 0–1 tools whose checks carry no time-dependent context, keyed by store, model and check. A new model starts a fresh cache. Flush with `POST /v1/admin/cache/flush`.
- **Never cached:** consent checks (they depend on the current time), checks with amount conditions, all tier 2–3 checks (run at higher consistency), and errors.
- The agent/tool registry is a frozen in-memory snapshot on every service, replaced when the registry service reports a new revision (it holds the request until something changes, or polls every 2 s if it can't), so lookups never wait on the network.
- The kill switch keeps a 1-second snapshot per node. A switch counts while PostgreSQL or Redis has it, and the store that misses one gets it back, so a Redis that comes back empty releases nothing. If a store goes down, its last known switches still count.
- A decision service that hasn't read the kill switches from PostgreSQL once since it started refuses every call, whatever the tier (`KILLSWITCH.UNAVAILABLE`).
- Engaging a kill switch needs one of the two stores; releasing needs both, otherwise it stays engaged (503).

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

225 unit tests (no Docker needed) cover each stage, the deny/approval combining order, fail-closed behaviour, A2A attenuation, the audit chain and tamper detection, the FGA cache, the STS (token exchange, trusted Keycloak tokens, persisted keys, downstream tool tokens), the proxies, policy validation, metrics, and the agent SDK (token refresh, refusals, in-process checks, the Extensions.AI pipeline and the Semantic Kernel filter, waiting for approval and resuming the same call once), the STS registry check, and approval grants (bound to the call, single use, never overriding a deny, fail closed), and limits (rate windows, loops, quotas given back when a call doesn't run, cost and run budgets, the fail-open and fail-closed fallback, shadow mode, 429 with `retryAfter`, and the SDK's run header and `LimitWait`), and step-up (password, old and unknown sign-ins challenged, tier defaults and per-tool policy, autonomous agents skipped, step-up before approval, the RFC 9470 challenge, `amr` to `acr` in the STS, a chain that can't freshen `auth_time`, and the SDK signing in again and retrying once), and confirmations on the user's device (opened only when asked and only for a user, single use, bound to the call, not an approval, step-up carried into the approval grant, and the SDK waiting for the answer), and audit search (filters, paging, time bounds, a record checked against its neighbours, tampering caught, decisions linked to their approval), and contextual policy (the shipped policies validate and pass their tests, business hours and time zones, advice turned into approval and satisfied by a grant, the classification ceiling, shadow policies recorded and counted, fail closed, signed bundles only, hot reload, rollback that polling does not undo, concurrent decisions, and replay), and consent (asked for only when it is all that's missing, with the task and a link, before step-up, never shadowed, revoked tokens refused and forgotten after they expire, tools still offered, the proxies' 403 and the SDK's guidance, and consents read back from their tuples), and DPoP (proofs for another method, URL, time or token refused, tampered and malformed proofs, a private key in the proof, bound tokens needing the DPoP scheme and an unused proof from their key, unbound Bearer tokens still working, the enforcement point's check and challenge, the STS binding tokens and requiring them by tier or manifest, and `DPOP.REQUIRED`).

The security regression suite (P3.10) is part of the same project, under the trait `Category=Security`: golden attack cases from `tests/security` (prompt injection in arguments and in tool results, exfiltration, forged and misused tokens, DPoP, approve-then-swap, delegation escalation, tenant crossing) that must never be permitted. CI runs it as its own step, and the `end-to-end` job runs the injection corpus against the real classifier and forged tokens against the running services (`scripts/security.ps1`). The red-team run (`tests/DecisionGateway.RedTeam`, started by hand) attacks the sample agent as a whole. After the end-to-end steps, the exercise scorer checks that every call the sample tools carried out matches a permitted decision on the same tool, user, agents and arguments (`docker-compose.exercise.yml`). See [tests/security/README.md](tests/security/README.md), and [docs/red-team-exercise](docs/red-team-exercise/README.md) for the security team's exercise.

```powershell
dotnet test --project tests/DecisionGateway.Decision.Engine.Tests -- --filter-trait "Category=Security"
```

Integration tests need Docker:

```powershell
dotnet test --project tests/DecisionGateway.IntegrationTests
```

They start real **Keycloak** (with `deploy/keycloak/gateway-realm.json`) and **OpenFGA** containers with Testcontainers, and run the STS and the PDP in-process with `WebApplicationFactory`: Keycloak sign-in → token exchange (groups carried) → decisions against the real FGA model (group membership as contextual tuples, consent, resource rights), `tools/visible` and batches, grant sync revoking a hand-written grant, and the audit chain, and step-up with real Keycloak TOTP (a password sign-in is asked to step up, an MFA sign-in pays), and the admin APIs with real Keycloak users (carol searches, alice and agents are refused, bob is asked to step up, then engages and releases a kill switch, both audited; script admin tokens still work), and the Cedar policies in the running service (the shadow policy recorded in the audit, bundle status, reload and rollback only for operators who stepped up), and the Consent Center against real OpenFGA (revoke, task-bound, time-bound and standing consents changing the next decision, an agent's tokens revoked, bad requests refused, MFA for tier-3 tools, admin review), and DPoP against the running STS and decision service (tokens bound to the proof key, proofs for another URL or reused refused at the token endpoint, a captured token or proof refused, a forged enforcement point header not skipping the check, and an unbound tier-3 token denied). They run audit search, paging, record checks and the column backfill against a real **PostgreSQL**. They also run the limit counters' Lua scripts against a real **Redis**: all-or-nothing charging, 50 concurrent calls that never overshoot, refunds, and sliding and run-time windows. About 40 seconds, most of it Keycloak starting.

```powershell
dotnet test --project tests/DecisionGateway.Registry.Tests
```

Registry tests need Docker as well. They cover the lifecycle and capability-expansion rules and the live HTTP client: ETags, fail static, fail closed. They also run the registry API against **PostgreSQL** with migrations and seed, roles, four-eyes, versioning and `If-Match`, the access flow, whole-registry validation, retirement revoking grants, GitOps round-trips and change-log tamper detection.

```powershell
dotnet test --project tests/DecisionGateway.Approvals.Tests
```

Approval tests need Docker too. They run the approval service against **PostgreSQL**. They cover:
- who may open requests, and who may see the inbox;
- a retried call reusing the open request;
- separation of duties (the subject, the agent's owners, the tool's approvers);
- reject and decide-once;
- requests and grants expiring;
- the log's hash chain;
- approvers being notified once per new request;
- approving a tier-3 call needing a recent MFA sign-in (rejecting doesn't, lower tiers don't);
- confirmations on the user's device, with a fake CIBA device: sent once, kept out of the inbox, confirmed only by that user, declined or timed out without a grant;
- the decision service's real client verifying a signed grant against JWKS and spending it once.

The admin UI has its own tests (access-matrix rules, four-eyes and role-based buttons, the call-approval card, including "Sign in again to approve", audit search and decision detail, and the kill-switch screen with step-up): `npm test` in `ui/registry-admin`, or without Node installed:

```powershell
docker run --rm -v ${PWD}/ui/registry-admin:/app -w /app node:22-alpine sh -c "npm ci && npm test && npm run build"
```

### Load test

`tests/DecisionGateway.LoadTests` drives the running stack as report-bot through the SDK, with a DPoP proof on every request. It reports p50, p90, p95, p99 and max per scenario against p99 targets (default: `decide` under 25 ms, `uncached` under 75 ms, `guardrails` under 150 ms):

```powershell
docker compose up -d --wait
dotnet run -c Release --project tests/DecisionGateway.LoadTests -- --duration 300 --warmup 10
```

| Scenario | Measures |
|---|---|
| `decide` | one permitted decision |
| `proxy` | the HTTP proxy's enforcement path (proof, decision, refusal; the tool isn't called) |
| `uncached` | one decision whose relationship check asks OpenFGA (a different invoice each time, so a Deny) |
| `guardrails` | one decision whose input guardrails (secrets, PII, injection) scan text (`--load-bot` only) |
| `visible` | `tools/visible` (no limits, as fast as the workers go) |

The gateway's own limits stay on. Tool calls are paced under invoices.get's rate limit (300 a minute for one agent), never repeat their arguments (loop detection), and rate-limited scenarios run a minute apart. So it measures latency at a realistic load for one agent, not the gateway's maximum throughput.

For throughput, `--load-bot` acts as **load-bot**, a dev-only agent whose tools (`load.probe`, `load.scan`) are decided like any tier 1 read but have no rate or loop limit; `--rate` then sets the load:

```powershell
dotnet run -c Release --project tests/DecisionGateway.LoadTests -- --load-bot --rate 200 --concurrency 16 --duration 60
```

The nightly workflow `.github/workflows/load.yml` runs it against the HA stack and keeps the results; run it by hand with `gh workflow run load -f rate=200`, or `-f soak=true` for a 30-minute soak of cached decisions (`-f duration=9000` for 2.5 hours, `-f memory_limit=true` to limit the memory of the .NET services); a soak also runs `scripts/pdp-diag.sh`: what fills the decision service's memory, its threads, and why a replica restarted. A p99 needs about 1,000 samples, which means 300 s at 4 calls a second. For scenarios that make a decision it also shows where the time went: each check and the audit write (stage `Audit`, which the decision waits for), with their mean in the slowest 1% of calls. The nightly run adds `scripts/audit-disk.sh`: commits on the bare disk before the load, and slow commits during it; and `scripts/disk-writes.sh`: what each container writes. Services log warnings, failures and retries, not every successful internal call (those are in the traces); the overlay `docker-compose.verbose-logs.yml` logs them all, and `gh workflow run load -f verbose_logs=true` runs the load test with it. The Aspire dashboard keeps the newest 10,000 traces, in memory (`DASHBOARD_MAX_TRACES`, `DASHBOARD_TMPFS` in `docker-compose.yml`). Results are written as JSON to `TestResults/load`. `--help` lists the options. The server-side share of each call is the `gateway.enforcement.overhead` histogram in the Aspire dashboard.

The Phase 2 baseline (P3.0) and the P3.7 results are in [docs/perf](docs/perf/README.md): throughput went from about 125 decisions a second (one chain lock per record) to 667; at 200 a second with two replicas the `decide` p99 was 23–52 ms across runs on a laptop, so the 25 ms target is not yet met reliably. The guardrail spikes (prompt-injection classifier, Presidio) are in [spikes/guardrails](spikes/guardrails/README.md).

## Claude Code skills

`.claude/skills` holds project skills for [Claude Code](https://claude.com/claude-code). It picks them up in this repo, or you run them as `/fix-defect`, `/review-pr` and `/load-test`:

| Skill | Does |
|---|---|
| `fix-defect` | reproduces a bug (issue, failing CI job or test), finds the root cause, fixes it with a regression test, runs the right suites and the demo, and opens a PR after you agree |
| `review-pr` | reviews a PR against the gateway's security and correctness checklist (fail closed, tokens and DPoP, grants, consent, registry loosening, audit, secrets, cross-platform scripts), shows you the findings, and posts them as inline comments once you approve |
| `load-test` | runs the load test above and reports the percentiles against the targets |

The first two use the [GitHub CLI](https://cli.github.com) (`gh auth login` once).

## Review bot

Claude reviews each new pull request (`.github/workflows/review-bot.yml`) and posts suggestions as one comment on the pull request and as a message in Slack. It only advises: it can't approve, block, push or merge. It runs when a pull request is opened, reopened or marked ready for review, not on each push after that. It skips drafts, forks (GitHub gives those no secrets) and promotions out of `QA`, `Release`, `Preprod`, `Prod` and `main`, whose code was reviewed on the way into `QA`.

The bot is off until you add repository secrets (GitHub: Settings, Secrets and variables, Actions):

| Secret | What it is |
|---|---|
| `CLAUDE_CODE_OAUTH_TOKEN` | Made with `claude setup-token`. Uses the Claude subscription of the person who made it. |
| `REVIEW_BOT_API_KEY` | An Anthropic API key, billed by use, for a bot that shouldn't depend on one person. Set this or the token; the key wins. |
| `SLACK_REVIEW_WEBHOOK_URL` | A Slack incoming webhook for one channel. Without it the bot posts on GitHub only. |

Test Slack with `gh workflow run review-bot`, which only sends a test message.

A pull request's text may try to steer the review. So the job that runs Claude can only read files and never holds the Slack address, and a second job posts the answer as untrusted text: no mentions, no links, no tokens (`scripts/review-post.py`, tests: `python scripts/review-post.test.py`). The review can still be wrong or be talked out of a finding, so it doesn't replace a person's review.

## Promotion

Code moves up one branch at a time: `Dev` → `QA` → `Release` → `Preprod` → `Prod` → `main`. Merging moves code between branches; nothing here deploys it.

**Ask.** On GitHub: Actions, promote, Run workflow, and pick the target. Or `gh workflow run promote -f target=QA -f reason="..."`. The bot opens the pull request and names who asked. It never approves or merges.

**Audit.** `.github/workflows/promotion-audit.yml` checks every pull request into those branches, whoever opened it, against fixed rules (no AI):

| Rule | Passes when |
|---|---|
| Right order | the change comes from the branch just below, in this repository |
| No skipped steps | everything on that branch came in through a promotion of its own, not a direct push |
| Tested | all seven `ci` jobs passed for this pull request on exactly this commit |
| Packages | no NuGet package has a known vulnerability, and no shipped npm package a high or critical one |
| Secrets | the new lines hold nothing that looks like a key or token |
| Personal data | the new lines hold no card number, US social security number, IBAN or email address; published test numbers and example domains (`*.example`, `*.test`, `contoso.com`) are fine |

It also lists changes that deserve a closer look (database, security policies, settings, packages, the checks and bots), which fail nothing. The result goes on the pull request, in a commit status and to Slack. After the merge it posts who approved, who merged and whether a second person was involved.

**Report only for now**: a failed audit doesn't block the merge. To make it block, require the status `promotion-audit (QA)` (and so on) on each branch, and protect `QA`, which still takes direct pushes.

**Records** are JSON files attached to the workflow run, kept for 90 days, and as public as the repository. A formal audit needs a private store of its own.

**Limits.** The audit follows the `ci` runs, because GitHub blocks the usual trigger (`pull_request_target`) in public repositories. So a merge whose message holds `[skip ci]` gets no record, and changing a pull request's target is only noticed at its next checks. The audit runs from `Dev`, so whoever can push to `Dev` can change its rules; such a change shows under "checks and bots" when it is promoted. The secret scan knows common token formats only. The personal data rule can't see names, street addresses or phone numbers, nor what is inside images and archives; it warns after the push, when a public repository has already shown the data. Both name the file and line, never the value.

Setup, once:
1. Create a GitHub App (Settings, Developer settings, GitHub Apps) with no webhook and repository permissions: Contents read, Pull requests read and write, and, for Slack, Actions read and write. Install it on this repository only.
2. Under Settings, Secrets and variables, Actions, add the variables `PROMOTION_APP_CLIENT_ID` and `PROMOTION_BOT` (the app's name as in its address, `github.com/apps/<name>`) and the secret `PROMOTION_APP_PRIVATE_KEY`.
3. For Slack, set `SLACK_PROMOTION_WEBHOOK_URL`; without it the audit uses the review bot's `SLACK_REVIEW_WEBHOOK_URL`.

Tests: `python scripts/promotion.test.py`.

### Promotion from Slack

`@auditbot promote to QA` in the channel starts the same promote workflow and answers in the thread with the pull request. You can add why: `@auditbot promote to QA because the demo is on Friday`. The audit's result comes as a message of its own in the channel.

The listener (`tools/DecisionGateway.AuditBot`) connects out to Slack (Socket Mode), so it needs no public address. It only hears you while it runs: a laptop is fine for a trial, everyday use needs a server. It understands fixed words only (no AI), listens in one channel, and takes requests only from the people listed in `PROMOTERS`. It can't approve or merge.

Setup, after the promote button works:
1. At https://api.slack.com/apps choose Create New App, From a manifest, pick the workspace and paste `deploy/auditbot/slack-app.yaml`. Install it, choosing the channel its messages go to, then type `/invite @auditbot` in that channel.
2. Make the folder `.auditbot` in your home folder. It stays outside the repository and never goes into Git. Put four files in it:

| File | Content |
|---|---|
| `slack-app-token.txt` | Basic Information, App-Level Tokens: generate one with the scope `connections:write` (`xapp-...`) |
| `slack-bot-token.txt` | OAuth & Permissions: Bot User OAuth Token (`xoxb-...`) |
| `github-private-key.pem` | the GitHub App's private key |
| `auditbot.env` | the settings below |

```
GITHUB_REPOSITORY=owner/name
GITHUB_CLIENT_ID=<the GitHub App's client ID>
SLACK_CHANNEL=<channel ID, starts with C>
PROMOTERS=<Slack member ID>=<GitHub name>,<Slack member ID>=<GitHub name>
```

A member ID is in that person's Slack profile, under the three dots, Copy member ID.

3. Start it and look at its log, which should say `Connected to Slack.`:

```powershell
docker compose -f docker-compose.auditbot.yml up --build -d
docker compose -f docker-compose.auditbot.yml logs auditbot
```

The GitHub App's key can do whatever the App may do, so keep the App to this one repository. The listener asks for less: start workflows, and read.

## Test data

| Agent | Mode | Tier | Tools granted |
|---|---|---|---|
| `invoice-assistant` | delegated | 3 | invoices.get, payments.pay, email.send |
| `support-copilot` | delegated | 2 | kb.search, tickets.create, invoices.get |
| `report-bot` | autonomous | 1 | kb.search, invoices.get |
| `load-bot` | autonomous | 1 | load.probe, load.scan (load tests only: no rate or loop limit) |

Delegation (P3.5): invoice-assistant may ask support-copilot to act for it (`delegatesTo`), so a chain
`act = [support-copilot, invoice-assistant]` is allowed; no agent may ask invoice-assistant. Every agent keeps the
default limit of 2 hops.

| Tool | Tier | Rules |
|---|---|---|
| `kb.search` | 0 | — |
| `invoices.get` | 1 | `can_read` on the invoice |
| `tickets.create` | 2 | `can_create_ticket` on the queue; queue must be support or finance |
| `payments.pay` | 3 | `can_pay` on the invoice, up to the approver's limit; approval over 1,000; hard maximum 25,000 |
| `email.send` | 3 | approval for recipients outside contoso.com (egress guardrail), card numbers sent outside blocked, injected instructions held for approval |
| `analytics.query` | 1 | **shadow mode**: no grants yet, so every call would be denied; calls go through and the audit records `shadowDecision: Deny` |

Step-up: `payments.pay` and `email.send` (tier 3) need an MFA sign-in from the last 10 minutes.

Limits: `payments.pay` 60 calls a minute and 500 a day; `email.send` 60 a minute, 0.05 USD a call, and at most 3 identical emails a minute; `invoice-assistant` 0.25 USD a run and 50 USD a day. Other tools use their tier's defaults.

Users (each with a seeded TOTP authenticator, `./scripts/totp.ps1`): **alice** (Keycloak group finance; payment limit 5,000 on INV-42), **bob** (group support), **carol** (no group; her consent to support-copilot has expired). In tenant fabrikam: **frank** (no roles) and **fiona** (registry viewer, audit reader, operator).

Knowledge base (P3.8): articles KB-101 (space general: support, finance, carol), KB-204 (support), KB-310 (finance) and
KB-400 (incidents: support people only). support-copilot reads general, support and finance, not incidents.

Consents (`policies/fga/tuples.json`, seeded only into a store that has none): alice and bob allow both delegated agents every tool they are granted, without an end; carol's consents to support-copilot ended in 2020.

## Who owns which relationships

| Relationship | Source of truth | How it reaches OpenFGA |
|---|---|---|
| Agent tool grants (`agent:x allowed_agent tool:y`) | `tools` list in `policies/manifests/agents.json` | The PDP syncs them at startup: missing grants are written, any other `allowed_agent` tuple is **deleted**. Only Approved agents get grants. |
| Delegation rules (`agent:b can_delegate_to agent:a`: A may ask B to act for it) | `delegatesTo` list in `policies/manifests/agents.json` (P3.5) | Synced with the tool grants, the same way: any other `can_delegate_to` tuple is **deleted**. The decision service checks one per hop of a chain, and the chain's length against the smallest `maxDelegationDepth` in it (default 2): `DELEGATION.NOT_ALLOWED`, `DELEGATION.TOO_DEEP`. |
| User group membership (`user:alice member group:finance`) | the identity provider (Keycloak groups) | Never stored. The `groups` claim travels user token → gateway token, and each check sends it as **contextual tuples**. Membership is as fresh as the token. |
| Consent (`user:alice delegator delegation:invoice-assistant/payments.pay`) | the user, in the [Consent Center](#consent-center) | The decision service writes and deletes the tuples when the user allows or revokes. Seeds are written only into a store with no consent yet. |
| Everything else (user grants, invoice, queue and knowledge-base rights) | `policies/fga/tuples.json` (seed data for now) | Written at startup. |

Policy files are checked in two layers, in CI (`Validate policy files` step: `dotnet test ... -- --filter-trait "Category=Policy"`) and again by the PDP at startup, which refuses to start on any error:
- **JSON Schemas** in `policies/schemas/` catch misspelled fields, wrong types, out-of-range tiers and malformed pins.
- **Cross-file rules** (`ManifestValidator`): grants point at registered tools within the agent's tier; resource types and relations exist in the FGA model; HTTP routes use only declared arguments; one audience per MCP server; seed tuples don't touch `allowed_agent` or user group membership, and reference known tools and agents.

Keep `policies/fga/model.fga` and `model.json` in step.

## Calling it yourself

```powershell
$user  = (irm -Method Post http://localhost:8081/realms/gateway/protocol/openid-connect/token -Body @{
  grant_type='password'; client_id='demo-cli'; username='alice'; password='dev-only-alice' }).access_token   # dev-only password grant
# For payments.pay and email.send (tier 3) sign in with MFA instead: client_id='demo-cli-mfa' and totp=<./scripts/totp.ps1 alice>
# invoice-assistant and support-copilot need DPoP proofs (see scripts/demo.ps1's New-DpopProof); report-bot (tier 1) can use Bearer:
$agent = (irm -Method Post http://localhost:5100/connect/token -ContentType application/x-www-form-urlencoded -Body @{
  grant_type='client_credentials'; client_id='report-bot'; client_secret='dev-only-report-bot-secret' }).access_token
irm -Method Post http://localhost:5200/v1/decisions -Headers @{Authorization="Bearer $agent"} -ContentType application/json `
  -Body '{"tool":"invoices.get","arguments":{"invoiceId":"INV-42"}}'
```

More decision API:
- `POST /v1/decisions:batch` with `{"requests": [...]}` (up to 50) decides several planned tool calls in one round trip; results come back in request order.
- `POST /v1/filter` with `{"relation": "can_read", "objects": [...]}` (up to 500) keeps the objects the user and every agent in the chain may see; see [Retrieval (RAG filtering)](#retrieval-rag-filtering).
- Set `"enforcement": "Shadow"` on a tool or agent manifest to watch it before enforcing: callers get `Permit` plus `shadowDecision`. The kill switch, unknown agents and audit failures are always enforced.
- An enforcement point sends its own token (scope `gateway.pep`) in `X-Pep-Authorization` next to the agent's token; the audit record names it in `enforcementPoint`.

An enforcement point (the `gateway-proxy` client) swaps a gateway token plus a Permit for a 60-second token only one tool accepts: the same token-exchange call with `audience=tool:invoices-api` and `decision_id=<id>`. Tools never see gateway or user tokens.

Admin endpoints (`/v1/killswitch`, `/v1/audit/...`, `/v1/admin/...`) take a token with the `gateway.admin` scope (the `gateway-admin` client, client credentials) or, for the audit and the kill switch, a person's Keycloak token with the `audit.reader` or `gateway.operator` role; see [Audit search and kill switch](#audit-search-and-kill-switch-admin-portal).

## Layout

```
src/
  DecisionGateway.Abstractions     contracts: requests, decisions, ports (FGA, audit, kill switch, registry)
  DecisionGateway.Decision.Engine  pipeline + stages + combining (no infrastructure dependencies)
  DecisionGateway.Policy           Cedar policies in-process (WebAssembly via Wasmtime), bundles, signatures, hot reload
  DecisionGateway.Decision.Fga     OpenFGA adapter, HybridCache decorator, store/model/tuple bootstrapper
  DecisionGateway.Infrastructure   in-memory/Postgres audit, in-memory/shared (PostgreSQL + Redis) kill switch, in-memory/Redis limit counters, cache wiring
  DecisionGateway.Registry.Api     agent and tool registry: lifecycle, versions, grants, change log (EF Core + PostgreSQL) + Dockerfile
  DecisionGateway.Registry.Client  registry for gateway services: live HTTP snapshot (polled) or the git manifests
  DecisionGateway.Approvals.Api    approval service: requests, separation of duties, signed single-use grants (EF Core + PostgreSQL) + Dockerfile
  DecisionGateway.Approvals.Client the decision service's client: open requests, verify grants (JWKS), spend them
  DecisionGateway.Decision.Api     PDP host (JWT validation, endpoints)        + Dockerfile
  DecisionGateway.Enforcement.Core enforcement point library: decision/tool-token clients, obligations, outcome mapping
  DecisionGateway.Proxy            YARP gateway proxy for HTTP tools                + Dockerfile
  DecisionGateway.McpProxy         MCP gateway proxy: filtered tools/list, pinning, enforced tools/call + Dockerfile
  DecisionGateway.A2aProxy         A2A gateway proxy: pinned agent cards, decided message/send, a token only the agent asked can use + Dockerfile
  DecisionGateway.Sdk              for agents: gateway tokens, PDP client, proxy HTTP handler, MCP connection, refusals
  DecisionGateway.Sdk.ExtensionsAI for agents on Microsoft.Extensions.AI: UseDecisionGateway()
  DecisionGateway.Sdk.SemanticKernel for agents on Semantic Kernel: function invocation filter
  DecisionGateway.Sdk.AgentFramework for agents on Microsoft Agent Framework: UseDecisionGateway(), approval pause and resume
  DecisionGateway.Sdk.AspNetCore   for tool APIs: accept only gateway tool tokens, read the caller
  DecisionGateway.SiemExport       exports the decision audit, approval log and registry log to a SIEM, signed (P3.6)
  DecisionGateway.Sts              Gateway STS (client credentials, RFC 8693, tool tokens, trusted IdPs) + Dockerfile
  DecisionGateway.ServiceDefaults  OpenTelemetry, health checks, HTTP resilience
  DecisionGateway.AppHost          Aspire orchestration
engine/     cedar: the Cedar engine wrapper (Rust), built to WebAssembly for DecisionGateway.Policy
tools/      DecisionGateway.PolicyTool: validate, test, replay, pack and sign policy bundles
            DecisionGateway.AuditBot: the Slack listener for "@auditbot promote to QA"  + Dockerfile
spikes/     policy-engine: Cedar in-process vs sidecar vs OPA, the measurements behind ADR 0002
samples/    mock Invoice and Tickets APIs, mock Payments and Email MCP servers, mock authenticator (the users' phones), sample agent, sample A2A agents
deploy/     Keycloak realm, Postgres init, the throwaway policy signing key
policies/   JSON Schemas, fga model + seed tuples, agent and tool manifests, Cedar policies + tests + recorded decisions
scripts/    demo.ps1, totp.ps1 (a test user's current sign-in code), build-cedar.ps1
ui/         registry-admin: React admin UI for agents, tools and access
tests/      unit tests (DecisionGateway.Decision.Engine.Tests), integration tests with containers (DecisionGateway.IntegrationTests,
            DecisionGateway.Registry.Tests, DecisionGateway.Approvals.Tests)
docs/adr/   architecture decisions (Phase 2: MCP only, Cedar, approvals, CIBA...)
```

## Deliberate shortcuts (so far)

- **Guardrail schemas are declared, not taken from MCP servers.** The schema guardrail checks the JSON Schema written in the tool manifest. The plan was to use the pinned MCP tool schema for MCP tools; the registry keeps only the pin's hash, so for now copy the reviewed schema from the MCP proxy's `GET /` into the manifest. The secrets check is pattern- and entropy-based: it misses credentials in formats it has no rule for, and its flags can be wrong, which is why they ask for approval rather than deny.
- **Users come from Keycloak; agents from the STS config.** The STS trusts user tokens from the issuers in `Sts:TrustedIssuers` (Keycloak in compose) and maps `preferred_username` to `user:<name>`. Agent client secrets are throwaway values in `appsettings.Development.json`; `/dev/login` remains as an offline stand-in (`demo.ps1 -UseDevLogin`), Development only. Signing keys are PEM files in a volume (`Sts:KeysPath`), rotated every 30 days, not yet in Key Vault / an HSM.
- **Proxies trust the STS with decision ids.** The proxies trust the STS to mint tool tokens on its word; the STS does not yet check the decision id with the PDP.
- **Approvals resume only over MCP.** The YARP proxy stops a call that needs approval but cannot carry a grant (ADR 0001). Notifications are email only (Teams/Slack later, behind the same `INotifier`). Approvers are roles or groups, not yet FGA relations. Request summaries are generic, not per-tool templates.
- **Limits are partly done.** Error-storm detection is not built, and an agent's owner is not emailed at 80% of a limit yet (a metric and a log warning only). Run ids come from the agent, so per-run limits stop runaway runs, not a determined caller. The Redis limit store assumes a single Redis node.
- **Step-up is checked at the gateway, not at Keycloak.** Keycloak's own `acr_values` level-of-authentication flows don't work with the password grant, so MFA is read from `amr`, and dev clients sign in with the password grant and a seeded TOTP secret. The portal doesn't ask Keycloak for a specific `acr`; it forces a fresh sign-in (`prompt=login`, `max_age=0`), which asks for the code because every user has one.
- **The users' phones are a mock.** The mock authenticator lets anyone who can open http://localhost:5800 answer for any test user, and keeps requests in memory. Keycloak's CIBA token is used only to see who confirmed, read from Keycloak's own token endpoint rather than verified again. CIBA runs in poll mode; ping and push are not used.
- **Portal sign-ins don't renew.** The portal's Keycloak token lasts 5 minutes and is not refreshed silently, so it asks you to sign in again. A kill switch engaged in an emergency needs MFA from the last 10 minutes, like approving a tier-3 call; scripts with the admin scope don't. Kill-switch history is in the decision audit, so an in-memory audit (outside compose) loses it on restart.
- **Policies see the call, not its arguments.** Argument rules in tool manifests are still declarative JSON, standing in for CEL. Cedar policies get the agent, the tool and the time, not argument values or prompt provenance. Bundles are signed with a key (cosign's format), not keyless Sigstore; the decision service polls a file rather than pulling from an OCI registry; and CI replays a committed sample of decisions, not the live audit.
- **Consent is per tool, not per scope or resource.** A consent covers one agent using one tool for one user; it can't yet be narrowed to an amount, a recipient or an invoice (argument rules and FGA resource rights still apply). Revoking an agent refuses its tokens by issue time (`iat`) rather than a `jti` deny-list, so the STS doesn't have to record every token; a token issued in the same second as the revocation is refused too. Consents live only in OpenFGA; their history is the audit chain, so an OpenFGA store lost without a backup loses them.
- **Bootstrapping happens at startup.** The PDP writes the FGA model and seed tuples itself and syncs agent grants from the registry (at startup and on every change). In production the model ships through policy CI/CD.
- **Registry changes arrive by long polling.** A change reaches the services within about a second, plus an FGA sync; if the registry can't hold requests they poll every 2 s. Use the kill switch for an immediate stop. `reviewBy` is stored but no recertification job enforces it yet, and the Aspire AppHost still uses the file registry.
- **DPoP covers agent tokens only.** ES256 only. `DPoP-Nonce` is required at the MCP proxy only; the HTTP proxy and the decision service rely on the 60 s window and the replay cache (shared in Redis in the HA overlay, per node otherwise). Tool tokens (60 s, one tool) and the tokens of enforcement points and admin scripts are not bound, and a provider's (Keycloak's) `cnf` on a user token is not checked. Since P3.5 a gateway token bound to a key is exchanged by another agent only with `subject_token_dpop`: a proof made with that key, for this token and the token endpoint, naming the agent it delegates to (`delegate`). Who must use DPoP follows the agent's risk tier, not its grants. HTTP is plain inside the compose network (no mTLS).
- **Telemetry is local and open.** The Aspire dashboard runs without sign-in and keeps data in memory; production would export OTLP to a collector or Azure Monitor. The latency SLOs are measured by the load test (docs/perf) rather than alerted on; `gateway.enforcement.overhead` and `gateway.decision.duration` have buckets fine enough below 30 ms to read a p99 from.
- **The sample agent's model is scripted.** No real LLM is wired in yet; any `IChatClient` drops in. Its users sign in through Keycloak's dev-only password grant, not device code or PKCE. In-process checks (`EnforcedInProcess`) are only as strong as the agent process: use them for tools that live inside the agent, and put real tools behind a proxy.
