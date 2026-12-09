using System.Security.Claims;
using DecisionGateway.Abstractions;
using DecisionGateway.Approvals.Client;
using DecisionGateway.Decision.Api;
using DecisionGateway.Decision.Engine;
using DecisionGateway.Decision.Fga;
using DecisionGateway.Infrastructure;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Caching.Hybrid;

var builder = WebApplication.CreateBuilder(args);
builder.AddServiceDefaults();

builder.Services.AddGatewayInfrastructure(builder.Configuration);
builder.Services.AddOpenFga(builder.Configuration);
builder.Services.AddDecisionEngine();
builder.Services.AddGatewayApprovals(builder.Configuration);
builder.Services.AddOpenApi();
builder.Services.AddProblemDetails();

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
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(ConfigureJwt)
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
    });
builder.Services.AddAuthorizationBuilder()
    .AddPolicy("agent", p => p.RequireAuthenticatedUser().RequireAssertion(c =>
        PrincipalFactory.FromClaims(c.User) is { PrimaryAgent: not null }))
    .AddPolicy("admin", p => p.RequireAuthenticatedUser().RequireAssertion(c =>
        c.User.FindAll("scope").Any(s => s.Value.Split(' ').Contains("gateway.admin"))));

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
}).RequireAuthorization("agent").WithName("VisibleTools");

// An agent asking about an approval request it caused (and, once approved, collecting the signed grant). Only the
// same user and agent see it; the approval service is never called by agents directly.
app.MapGet("/v1/approvals/{id}", async (string id, HttpContext http, IServiceProvider sp, CancellationToken ct) =>
{
    if (sp.GetService<IApprovalGateway>() is not { } approvals)
        return Results.Problem("Approvals are not configured on this gateway.", statusCode: 503);
    var principal = PrincipalFactory.FromClaims(http.User)!;
    var view = await approvals.GetForRequesterAsync(id, principal.Subject, GatewayPrincipal.IdOf(principal.PrimaryAgent!), ct);
    return view is null ? Results.NotFound() : Results.Ok(view);
}).RequireAuthorization("agent").WithName("ApprovalStatus");

app.MapGet("/v1/whoami", (ClaimsPrincipal user) => Results.Ok(PrincipalFactory.FromClaims(user)))
    .RequireAuthorization();

// ---- Registry (read-only view of what this decision service is using; changes go through the registry service) ----
app.MapGet("/v1/registry/agents", async (IRegistry r, CancellationToken ct) => Results.Ok(await r.ListAgentsAsync(ct))).RequireAuthorization();
app.MapGet("/v1/registry/tools", async (IRegistry r, CancellationToken ct) => Results.Ok(await r.ListToolsAsync(ct))).RequireAuthorization();
app.MapGet("/v1/registry/revision", (IRegistryChangeFeed f) => Results.Ok(new { f.Revision, f.IsLoaded })).RequireAuthorization();

// ---- Kill switch ----
var ks = app.MapGroup("/v1/killswitch").RequireAuthorization("admin");
ks.MapGet("/", async (IKillSwitch k, CancellationToken ct) => Results.Ok(await k.ListAsync(ct)));
ks.MapPost("/", async (KillSwitchRequest body, ClaimsPrincipal user, IKillSwitch k, TimeProvider clock, CancellationToken ct) =>
{
    var target = body.Scope == KillSwitchScope.Global ? "*" : body.Target;
    if (string.IsNullOrWhiteSpace(target)) return Results.BadRequest(new { error = "target is required unless scope is Global" });
    var entry = new KillSwitchEntry(body.Scope, target, body.Reason ?? "not given", user.FindFirstValue("sub") ?? "unknown", clock.GetUtcNow());
    await k.ActivateAsync(entry, ct);
    return Results.Ok(entry);
});
ks.MapDelete("/{scope}/{target}", async (KillSwitchScope scope, string target, IKillSwitch k, CancellationToken ct) =>
    await k.DeactivateAsync(scope, target, ct) ? Results.NoContent() : Results.NotFound());

// ---- Audit ----
var audit = app.MapGroup("/v1/audit").RequireAuthorization("admin");
audit.MapGet("/decisions", async (IAuditSink a, int? limit, CancellationToken ct) => Results.Ok(await a.RecentAsync(Math.Clamp(limit ?? 50, 1, 500), ct)));
audit.MapGet("/decisions/{id}", async (string id, IAuditSink a, CancellationToken ct) =>
    await a.GetAsync(id, ct) is { } r ? Results.Ok(r) : Results.NotFound());
audit.MapGet("/verify", async (IAuditSink a, CancellationToken ct) => Results.Ok(await a.VerifyAsync(ct)));

// ---- Admin ----
app.MapPost("/v1/admin/cache/flush", async (HybridCache cache, CancellationToken ct) =>
{
    await cache.RemoveByTagAsync(CachingFgaAuthorizer.CacheTag, ct);
    return Results.NoContent();
}).RequireAuthorization("admin");
app.MapGet("/v1/admin/fga", (FgaState s) => Results.Ok(new { s.Ready, s.StoreId, s.ModelId })).RequireAuthorization("admin");

app.Run();

public sealed record KillSwitchRequest(KillSwitchScope Scope, string? Target, string? Reason);

public sealed record BatchDecisionRequest(List<DecisionRequest>? Requests)
{
    public const int MaxItems = 50;
}

public partial class Program;
