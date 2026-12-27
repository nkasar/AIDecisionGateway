using System.Security.Claims;
using DecisionGateway.Abstractions;
using DecisionGateway.Approvals.Client;
using DecisionGateway.Decision.Api;
using DecisionGateway.Decision.Engine;
using DecisionGateway.Decision.Fga;
using DecisionGateway.Infrastructure;
using DecisionGateway.Infrastructure.Guardrails;
using DecisionGateway.Policy;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Caching.Hybrid;

var builder = WebApplication.CreateBuilder(args);
builder.AddServiceDefaults();

builder.Services.AddGatewayInfrastructure(builder.Configuration);
builder.Services.AddOpenFga(builder.Configuration);
builder.Services.AddDecisionEngine();
builder.Services.AddContentGuardrails();

// ---- Contextual policy (P2.7): Cedar, in-process ----
var policySection = builder.Configuration.GetSection(PolicyOptions.Section);
if (policySection.GetValue<bool>("Enabled"))
{
    string? Rooted(string? path) => string.IsNullOrWhiteSpace(path) ? null
        : Path.IsPathRooted(path) ? path : Path.GetFullPath(Path.Combine(builder.Environment.ContentRootPath, path));
    builder.Services.AddCedarPolicies(o =>
    {
        policySection.Bind(o);
        o.Bundle = Rooted(o.Bundle);
        o.Directory = o.Bundle is null ? Rooted(o.Directory) : null;
        o.PublicKeyPath = Rooted(o.PublicKeyPath);
        if (string.IsNullOrWhiteSpace(o.PublicKey)) o.PublicKey = null;
    });
    builder.Services.AddPolicyStage(h => builder.Configuration.GetSection(BusinessHoursOptions.Section).Bind(h));
    // Replicas share rollbacks and forced reloads over Redis when it is configured (P3.7).
    builder.Services.AddSingleton(sp => new PolicyFleet(sp.GetRequiredService<PolicyStore>(), sp.GetRequiredService<ILogger<PolicyFleet>>(),
        sp.GetService<StackExchange.Redis.IConnectionMultiplexer>()));
    builder.Services.AddHostedService(sp => sp.GetRequiredService<PolicyFleet>());
}
builder.Services.AddGatewayApprovals(builder.Configuration);
builder.Services.AddOpenApi();
builder.Services.AddProblemDetails();
// The engine limits its own decisions (and says why it refused); the other questions agents and proxies ask get the same
// limit here. 503: whoever asked refuses, as when this service is down.
builder.Services.AddRequestTimeouts(o => o.AddPolicy("decision", new Microsoft.AspNetCore.Http.Timeouts.RequestTimeoutPolicy
{
    Timeout = TimeSpan.FromSeconds(builder.Configuration.GetValue("Gateway:Decision:LimitSeconds", new DecisionLimitOptions().LimitSeconds)),
    TimeoutStatusCode = StatusCodes.Status503ServiceUnavailable
}));

// ---- Authentication: access tokens from the Gateway STS ----
var auth = builder.Configuration.GetSection("Gateway:Auth");
void ConfigureJwt(JwtBearerOptions o)
{
        o.MapInboundClaims = false;
        o.MetadataAddress = auth["MetadataAddress"] ?? "http://localhost:5100/.well-known/openid-configuration";
        o.RequireHttpsMetadata = auth.GetValue("RequireHttpsMetadata", true);
        o.TokenValidationParameters.ValidIssuer = auth["Issuer"];
        o.TokenValidationParameters.ValidAudience = auth["Audience"] ?? "decision-gateway";
        o.TokenValidationParameters.ValidTypes = ["at+jwt"];
        o.TokenValidationParameters.ValidAlgorithms = ["RS256"];
        o.TokenValidationParameters.ClockSkew = TimeSpan.FromSeconds(30);
        o.TokenValidationParameters.NameClaimType = "sub";
}
// Agents' tokens may be DPoP-bound (P2.8): checked against a fresh proof on every direct call; each proof works once.
// One cache for every replica when Gateway:Dpop:ReplayCache is Redis (P3.7).
DecisionGateway.Enforcement.Core.ServiceCollectionExtensions.AddDpopReplayCache(builder.Services, builder.Configuration);
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(o => { ConfigureJwt(o); o.Events = DpopAuth.Events(); })
    // An enforcement point (proxy) asking for an agent sends the agent's token as Authorization and its
    // own token (scope gateway.pep) as X-Pep-Authorization, so the audit records who enforced the call.
    .AddJwtBearer(PepAuth.Scheme, o =>
    {
        ConfigureJwt(o);
        o.Events = new JwtBearerEvents
        {
            OnMessageReceived = m =>
            {
                var h = m.Request.Headers[PepAuth.Header].ToString();
                m.Token = h.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) ? h[7..].Trim() : null;
                if (m.Token is null) m.NoResult();
                return Task.CompletedTask;
            }
        };
    })
    // People in the admin portal (P2.5): Keycloak tokens for the audit and kill-switch APIs.
    .AddAdminUsers(builder.Configuration);
builder.Services.Configure<AdminOptions>(builder.Configuration.GetSection(AdminOptions.Section));
// Consent Center (P2.6): where RequireConsent answers send the user, and how long revoked tokens are remembered.
builder.Services.Configure<ConsentOptions>(builder.Configuration.GetSection(ConsentOptions.Section));
builder.Services.AddSingleton<DecisionGateway.Decision.Engine.ConsentLinks>();
builder.Services.AddCors(o => o.AddDefaultPolicy(p => p
    .WithOrigins(builder.Configuration.GetSection("Gateway:CorsOrigins").Get<string[]>() ?? ["http://localhost:5600", "http://localhost:5173"])
    .AllowAnyHeader().AllowAnyMethod().WithExposedHeaders("WWW-Authenticate")));
builder.Services.AddAuthorizationBuilder()
    .AddPolicy("agent", p => p.RequireAuthenticatedUser().RequireAssertion(c =>
        PrincipalFactory.FromClaims(c.User) is { PrimaryAgent: not null }))
    .AddPolicy("admin", p => p.RequireAuthenticatedUser().RequireAssertion(c =>
        c.User.FindAll("scope").Any(s => s.Value.Split(' ').Contains("gateway.admin"))))
    .AddAdminPolicies();
builder.Services.AddAuthorizationBuilder().AddAuditFeedPolicy();

var app = builder.Build();

// Refuse to start on inconsistent policy files (the same checks run in CI). A live registry is validated by the
// registry service on every write instead.
if (app.Services.GetRequiredService<IRegistryChangeFeed>().Revision == "file")
{
    var registry = app.Services.GetRequiredService<IRegistry>();
    var fga = app.Services.GetRequiredService<Microsoft.Extensions.Options.IOptions<OpenFgaOptions>>().Value;
    string Policy(string path) => Path.IsPathRooted(path) ? path
        : File.Exists(Path.Combine(app.Environment.ContentRootPath, path)) ? Path.Combine(app.Environment.ContentRootPath, path)
        : Path.Combine(AppContext.BaseDirectory, path);
    var errors = DecisionGateway.Infrastructure.Registry.ManifestValidator.Validate(
        await registry.ListAgentsAsync(), await registry.ListToolsAsync(),
        File.ReadAllText(Policy(fga.ModelPath)),
        fga.Bootstrap ? File.ReadAllText(Policy(fga.TuplesPath)) : null);
    if (errors.Count > 0)
        throw new InvalidOperationException("Policy files are invalid:" + Environment.NewLine + " - " + string.Join(Environment.NewLine + " - ", errors));
}

app.UseExceptionHandler();
app.UseCors();
app.UseRequestTimeouts();
app.UseAuthentication();
app.UseAuthorization();
if (app.Environment.IsDevelopment()) app.MapOpenApi();
app.MapDefaultEndpoints();

app.MapGet("/", () => Results.Ok(new { service = "decision-gateway-pdp", docs = "/openapi/v1.json" }));

// ---- Decisions ----
app.MapPost("/v1/decisions", async (DecisionRequest request, HttpContext http, IDecisionEngine engine, CancellationToken ct) =>
{
    var (pepOk, pep) = await PepAuth.ResolveAsync(http);
    if (!pepOk) return PepAuth.Rejected();
    var principal = PrincipalFactory.FromClaims(http.User)!;
    return Results.Ok(await engine.DecideAsync(request, principal, pep, ct));
}).RequireAuthorization("agent").WithName("Decide");

// Output check (P3.4): an enforcement point hands over a tool's result before the agent sees it. Only enforcement
// points may ask (X-Pep-Authorization), with the agent's token, for a decision made for that agent.
app.MapPost("/v1/decisions/{id}/output", async (string id, OutputCheckRequest request, HttpContext http,
    DecisionGateway.Decision.Engine.Guardrails.OutputGuard guard, CancellationToken ct) =>
{
    var (pepOk, pep) = await PepAuth.ResolveAsync(http);
    if (!pepOk) return PepAuth.Rejected();
    if (pep is null)
        return Results.Json(new { error = "pep_required", error_description = $"Only an enforcement point may check a result: send {PepAuth.Header}." }, statusCode: 403);
    var outcome = await guard.CheckAsync(id, PrincipalFactory.FromClaims(http.User)!, pep, request, ct);
    return outcome.Response is { } response
        ? Results.Ok(response)
        : Results.Json(new { error = outcome.Error, error_description = outcome.Message }, statusCode: outcome.Status);
}).RequireAuthorization("agent").WithRequestTimeout("decision").WithName("CheckOutput");

// P3.3: the agent reports untrusted content it read outside the gateway (a web page it fetched itself). Taints its run;
// nothing clears it.
app.MapPost("/v1/runs/taint", async (RunTaintRequest request, HttpContext http,
    DecisionGateway.Decision.Engine.RunReports reports, CancellationToken ct) =>
{
    var outcome = await reports.TaintAsync(PrincipalFactory.FromClaims(http.User)!, request, http.Request.Headers["Gateway-Run"].ToString(), ct);
    return outcome.State is { } state
        ? Results.Ok(new { tainted = state.Tainted, sources = state.Sources })
        : Results.Json(new { error = outcome.Error, error_description = outcome.Message }, statusCode: outcome.Status);
}).RequireAuthorization("agent").WithRequestTimeout("decision").WithName("ReportRunTaint");

// RAG filtering (P3.8): of up to 500 objects (document ids from a vector search), the ones the user and every agent in
// the chain may see, through one batch of relationship checks; audited as one decision (kind filter).
app.MapPost("/v1/filter", async (DecisionGateway.Decision.Engine.FilterRequest request, HttpContext http,
    DecisionGateway.Decision.Engine.ObjectFilter filter, CancellationToken ct) =>
{
    var (pepOk, pep) = await PepAuth.ResolveAsync(http);
    if (!pepOk) return PepAuth.Rejected();
    var outcome = await filter.FilterAsync(PrincipalFactory.FromClaims(http.User)!, request, pep, ct);
    return outcome.Response is { } response
        ? Results.Ok(response)
        : Results.Json(new { error = outcome.Error, error_description = outcome.Message }, statusCode: outcome.Status);
}).RequireAuthorization("agent").WithRequestTimeout("decision").WithName("Filter");

// A2A (P3.5): may the calling agent ask another to act for it? Only the A2A proxy asks (X-Pep-Authorization), with the
// caller's token; audited as one decision (kind delegation), whose id the token for the asked agent carries.
app.MapPost("/v1/a2a/decisions", async (DecisionGateway.Decision.Engine.A2aDecisionRequest request, HttpContext http,
    DecisionGateway.Decision.Engine.A2aGate gate, CancellationToken ct) =>
{
    var (pepOk, pep) = await PepAuth.ResolveAsync(http);
    if (!pepOk) return PepAuth.Rejected();
    if (pep is null)
        return Results.Json(new { error = "pep_required", error_description = $"Only an enforcement point may ask: send {PepAuth.Header}." }, statusCode: 403);
    var outcome = await gate.DecideAsync(PrincipalFactory.FromClaims(http.User)!, request, pep, ct);
    return outcome.Response is { } response
        ? Results.Ok(response)
        : Results.Json(new { error = outcome.Error, error_description = outcome.Message }, statusCode: outcome.Status);
}).RequireAuthorization("agent").WithRequestTimeout("decision").WithName("DecideDelegation");

// Several tool calls planned by one agent turn, decided together (results in request order).
app.MapPost("/v1/decisions:batch", async (BatchDecisionRequest batch, HttpContext http, IDecisionEngine engine, CancellationToken ct) =>
{
    if (batch.Requests is not { Count: > 0 and <= BatchDecisionRequest.MaxItems })
        return Results.BadRequest(new { error = $"requests must hold 1 to {BatchDecisionRequest.MaxItems} items" });
    var (pepOk, pep) = await PepAuth.ResolveAsync(http);
    if (!pepOk) return PepAuth.Rejected();
    var principal = PrincipalFactory.FromClaims(http.User)!;
    var results = await Task.WhenAll(batch.Requests.Select(r => engine.DecideAsync(r, principal, pep, ct)));
    return Results.Ok(new { results });
}).RequireAuthorization("agent").WithName("DecideBatch");

// Tools this caller may be offered (MCP tools/list filtering); per-call checks still run on each decision.
app.MapGet("/v1/tools/visible", async (HttpContext http, ToolVisibility visibility, CancellationToken ct) =>
{
    var (pepOk, _) = await PepAuth.ResolveAsync(http);
    if (!pepOk) return PepAuth.Rejected();
    return Results.Ok(new { tools = await visibility.VisibleToolsAsync(PrincipalFactory.FromClaims(http.User)!, ct) });
}).RequireAuthorization("agent").WithRequestTimeout("decision").WithName("VisibleTools");

// An agent asking about an approval request it caused (and, once approved, collecting the signed grant). Only the
// same user and agent see it; the approval service is never called by agents directly.
app.MapGet("/v1/approvals/{id}", async (string id, HttpContext http, IServiceProvider sp, CancellationToken ct) =>
{
    if (sp.GetService<IApprovalGateway>() is not { } approvals)
        return Results.Problem("Approvals are not configured on this gateway.", statusCode: 503);
    var principal = PrincipalFactory.FromClaims(http.User)!;
    var view = await approvals.GetForRequesterAsync(id, principal.TenantId, principal.Subject, GatewayPrincipal.IdOf(principal.PrimaryAgent!), ct);
    return view is null ? Results.NotFound() : Results.Ok(view);
}).RequireAuthorization("agent").WithRequestTimeout("decision").WithName("ApprovalStatus");

app.MapGet("/v1/whoami", (ClaimsPrincipal user) => Results.Ok(PrincipalFactory.FromClaims(user)))
    .RequireAuthorization();

// ---- Registry (read-only view of what this decision service is using; changes go through the registry service) ----
// P3.9: the caller's tenant's part only.
app.MapGet("/v1/registry/agents", async (IRegistry r, ClaimsPrincipal user, CancellationToken ct) =>
    Results.Ok(await r.ForTenant(PrincipalFactory.TenantOf(user)).ListAgentsAsync(ct))).RequireAuthorization();
app.MapGet("/v1/registry/tools", async (IRegistry r, ClaimsPrincipal user, CancellationToken ct) =>
    Results.Ok(await r.ForTenant(PrincipalFactory.TenantOf(user)).ListToolsAsync(ct))).RequireAuthorization();
app.MapGet("/v1/registry/revision", (IRegistryChangeFeed f) => Results.Ok(new { f.Revision, f.IsLoaded })).RequireAuthorization();

// ---- Audit search, decision detail and kill switch (P2.5) ----
app.MapAdminEndpoints();
app.MapRiskEndpoints();
app.MapAuditFeedEndpoints();
app.MapPolicyEndpoints();
app.MapConsentEndpoints();
app.AuditPolicyChanges();

// ---- Admin ----
app.MapPost("/v1/admin/cache/flush", async (FgaCacheInvalidator invalidator, CancellationToken ct) =>
{
    await invalidator.FlushAsync(ct);
    return Results.NoContent();
}).RequireAuthorization("admin");
app.MapGet("/v1/admin/fga", (FgaState s) => Results.Ok(new { s.Ready, s.StoreId, s.ModelId, tenants = s.Stores })).RequireAuthorization("admin");

app.Run();

public sealed record BatchDecisionRequest(List<DecisionRequest>? Requests)
{
    public const int MaxItems = 50;
}

public partial class Program;
