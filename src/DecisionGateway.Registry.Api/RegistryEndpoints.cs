using System.Security.Claims;
using DecisionGateway.Abstractions;
using DecisionGateway.Registry.Api.Data;
using DecisionGateway.Registry.Api.Domain;
using DecisionGateway.Registry.Client;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Registry.Api;

public sealed record ReasonBody(string? Reason);

public static class RegistryEndpoints
{
    private static readonly string[] AgentActions = ["submit", "approve", "suspend", "reactivate", "retire"];

    /// <summary>The longest a snapshot request may wait for a change.</summary>
    public const int MaxWaitSeconds = 30;

    public static void MapRegistryEndpoints(this IEndpointRouteBuilder app)
    {
        var v1 = app.MapGroup("/v1");
        // P3.9: every request sees and changes its own tenant's registry only. Runs after authorization (the user is
        // known) and before the handler queries anything; the query filters read the scope at query time.
        v1.AddEndpointFilter(async (ctx, next) =>
        {
            ctx.HttpContext.RequestServices.GetRequiredService<TenantScope>().Use(ctx.HttpContext.User.Tenant());
            return await next(ctx);
        });

        // ---- Snapshot for gateway services (ETag / If-None-Match) ----
        // ?wait=N (P3.7, at most 30 s): with If-None-Match, hold the request until the snapshot changes or N seconds
        // pass (then 304). Clients ask again at once, so a change reaches every gateway service within milliseconds.
        // Gateway services get every tenant's registry, each entry naming its tenant; people get their own tenant's.
        v1.MapGet("/snapshot", async (HttpContext http, SnapshotCache cache, RegistryService registry, RegistryChangeSignal changes,
            TimeProvider clock, int? wait, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var deadline = clock.GetUtcNow() + TimeSpan.FromSeconds(Math.Clamp(wait ?? 0, 0, MaxWaitSeconds));
            http.Response.Headers["Registry-Wait"] = MaxWaitSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture);
            while (true)
            {
                var next = changes.Next;   // taken before reading, so a change in between still wakes us
                var snapshot = await cache.GetAsync(registry, ct);
                var etag = $"\"{snapshot.Revision}\"";
                var unchanged = http.Request.Headers.IfNoneMatch.Any(v => v is not null && v.Split(',').Select(x => x.Trim()).Contains(etag));
                if (!unchanged) { http.Response.Headers.ETag = etag; return Results.Ok(user.IsPerson() ? OneTenant(snapshot, user.Tenant()) : snapshot); }
                var now = clock.GetUtcNow();
                var until = cache.NextExpiry is { } expiry && expiry < deadline ? expiry : deadline;
                if (until <= now) { http.Response.Headers.ETag = etag; return Results.StatusCode(StatusCodes.Status304NotModified); }
                try { await next.WaitAsync(until - now, clock, ct); }
                catch (TimeoutException) { }
            }
        }).RequireAuthorization(RegistryAuth.Read);

        // ---- Agents ----
        var agents = v1.MapGroup("/agents");
        agents.MapGet("/", (RegistryService r, CancellationToken ct) => r.ListAgentsAsync(ct)).RequireAuthorization(RegistryAuth.Read);
        agents.MapGet("/{id}", async (string id, HttpContext http, RegistryService r, CancellationToken ct) =>
            Versioned(http, await r.GetAgentAsync(id, ct), a => a.Version)).RequireAuthorization(RegistryAuth.Read);
        agents.MapGet("/{id}/versions", (string id, RegistryService r, CancellationToken ct) => r.VersionsAsync(RegistryService.AgentType, id, ct))
            .RequireAuthorization(RegistryAuth.Read);
        agents.MapPost("/", async (NewAgent body, HttpContext http, ClaimsPrincipal user, RegistryService r, CancellationToken ct) =>
        {
            var a = await r.CreateAgentAsync(body.Id, body.Spec, user.Actor(), ct);
            http.Response.Headers.ETag = $"\"{a.Version}\"";
            return Results.Created($"/v1/agents/{a.Id}", a);
        }).RequireAuthorization(RegistryAuth.Edit);
        agents.MapPut("/{id}", async (string id, AgentSpecBody body, HttpContext http, ClaimsPrincipal user, RegistryService r, CancellationToken ct) =>
            Versioned(http, await r.UpdateAgentAsync(id, body.ToSpec(), IfMatch(http), user.Actor(), body.Reason, ct), a => a.Version))
            .RequireAuthorization(RegistryAuth.Edit);
        foreach (var action in AgentActions)
            agents.MapPost($"/{{id}}:{action}", async (string id, ReasonBody? body, HttpContext http, ClaimsPrincipal user, RegistryService r, CancellationToken ct) =>
                Versioned(http, await r.TransitionAgentAsync(id, action, IfMatch(http), user.Actor(), body?.Reason, ct), a => a.Version))
                .RequireAuthorization(action == "submit" ? RegistryAuth.Edit : RegistryAuth.Approve);

        // ---- Tools ----
        var tools = v1.MapGroup("/tools");
        tools.MapGet("/", (RegistryService r, CancellationToken ct) => r.ListToolsAsync(ct)).RequireAuthorization(RegistryAuth.Read);
        tools.MapGet("/{id}", async (string id, HttpContext http, RegistryService r, CancellationToken ct) =>
            Versioned(http, await r.GetToolAsync(id, ct), t => t.Version)).RequireAuthorization(RegistryAuth.Read);
        tools.MapGet("/{id}/versions", (string id, RegistryService r, CancellationToken ct) => r.VersionsAsync(RegistryService.ToolType, id, ct))
            .RequireAuthorization(RegistryAuth.Read);
        tools.MapPost("/", async (ToolDescriptor body, HttpContext http, ClaimsPrincipal user, RegistryService r, CancellationToken ct) =>
        {
            var t = await r.CreateToolAsync(body, user.Actor(), ct);
            http.Response.Headers.ETag = $"\"{t.Version}\"";
            return Results.Created($"/v1/tools/{t.Id}", t);
        }).RequireAuthorization(RegistryAuth.Edit);
        tools.MapPut("/{id}", async (string id, ToolDescriptor body, string? reason, HttpContext http, ClaimsPrincipal user, RegistryService r, CancellationToken ct) =>
            Versioned(http, await r.UpdateToolAsync(id, body, IfMatch(http), user.Actor(), reason, ct), t => t.Version))
            .RequireAuthorization(RegistryAuth.Edit);
        foreach (var action in AgentActions)
            tools.MapPost($"/{{id}}:{action}", async (string id, ReasonBody? body, HttpContext http, ClaimsPrincipal user, RegistryService r, CancellationToken ct) =>
                Versioned(http, await r.TransitionToolAsync(id, action, IfMatch(http), user.Actor(), body?.Reason, ct), t => t.Version))
                .RequireAuthorization(action == "submit" ? RegistryAuth.Edit : RegistryAuth.Approve);

        // ---- Grants: one agent's access to one tool ----
        var grants = v1.MapGroup("/grants");
        grants.MapGet("/", (string? agentId, string? toolId, GrantStatus? status, RegistryService r, CancellationToken ct) =>
            r.GrantsAsync(agentId, toolId, status, ct)).RequireAuthorization(RegistryAuth.Read);
        grants.MapPost("/", async (GrantRequest body, ClaimsPrincipal user, RegistryService r, CancellationToken ct) =>
        {
            var g = await r.RequestGrantAsync(body, user.Actor(), ct);
            return Results.Created($"/v1/grants/{g.Id}", g);
        }).RequireAuthorization(RegistryAuth.Edit);
        grants.MapPost("/{id:guid}:approve", (Guid id, ReasonBody? body, ClaimsPrincipal user, RegistryService r, CancellationToken ct) =>
            r.DecideGrantAsync(id, true, user.Actor(), body?.Reason, ct)).RequireAuthorization(RegistryAuth.Approve);
        grants.MapPost("/{id:guid}:reject", (Guid id, ReasonBody? body, ClaimsPrincipal user, RegistryService r, CancellationToken ct) =>
            r.DecideGrantAsync(id, false, user.Actor(), body?.Reason, ct)).RequireAuthorization(RegistryAuth.Approve);
        // Taking access away never widens it, so editors may revoke too.
        grants.MapPost("/{id:guid}:revoke", (Guid id, ReasonBody? body, ClaimsPrincipal user, RegistryService r, CancellationToken ct) =>
            r.RevokeGrantAsync(id, user.Actor(), body?.Reason, ct)).RequireAuthorization(RegistryAuth.Edit);

        // ---- Access matrix (admin UI home): agents x tools with live grants ----
        v1.MapGet("/access-matrix", async (RegistryService r, CancellationToken ct) => new
        {
            agents = await r.ListAgentsAsync(ct),
            tools = (await r.ListToolsAsync(ct)).Select(t => new { t.Id, t.Description, t.Owner, t.RiskTier, t.SideEffect, t.Status, t.Enforcement }),
            grants = (await r.GrantsAsync(null, null, null, ct)).Where(g => g.Status is GrantStatus.Requested or GrantStatus.Approved)
        }).RequireAuthorization(RegistryAuth.Read);

        // ---- Change log ----
        // People read their own tenant's changes. Gateway services (the SIEM export) read every tenant's, each event naming
        // its tenant: the hash chain spans every tenant, so a reader of one tenant's events would see holes in it.
        v1.MapGet("/events", (long? after, string? entityType, string? entityId, int? limit, string? order, ClaimsPrincipal user, TenantScope scope,
            RegistryService r, CancellationToken ct) =>
        {
            if (!user.IsPerson()) scope.UseAll();
            return r.EventsAsync(after, entityType, entityId, limit ?? 100, ct, string.Equals(order, "asc", StringComparison.OrdinalIgnoreCase));
        }).RequireAuthorization(RegistryAuth.Read);
        v1.MapGet("/events:verify", (RegistryService r, CancellationToken ct) => r.VerifyChainAsync(ct)).RequireAuthorization(RegistryAuth.Read);

        // ---- GitOps ----
        v1.MapPost("/manifests:validate", (ManifestSet body, RegistryService r) =>
        {
            var errors = r.Validate(body);
            return Results.Ok(new { valid = errors.Count == 0, errors });
        }).RequireAuthorization(RegistryAuth.Read);
        v1.MapPost("/manifests:apply", (ManifestSet body, ClaimsPrincipal user, RegistryService r, CancellationToken ct) =>
            r.ApplyAsync(body, user.Actor(), ct)).RequireAuthorization(RegistryAuth.Approve);
        v1.MapGet("/manifests:export", (RegistryService r, CancellationToken ct) => r.ExportAsync(ct)).RequireAuthorization(RegistryAuth.Read);

        app.MapGet("/v1/me", (ClaimsPrincipal user) => new
        {
            actor = user.Actor(),
            tenant = user.Tenant(),   // P3.9: the portal shows whose registry this is
            roles = user.FindAll("roles").Select(c => c.Value).Where(r => r.StartsWith("registry.")).Distinct()
        }).RequireAuthorization(RegistryAuth.Read);
    }

    /// <summary>One tenant's part of the all-tenant snapshot, without the tenant names (the same revision).</summary>
    private static RegistrySnapshot OneTenant(RegistrySnapshot s, string tenant) => s with
    {
        Agents = [.. s.Agents.Where(a => a.Tenant == tenant).Select(a => a with { Tenant = null })],
        Tools = [.. s.Tools.Where(t => t.Tenant == tenant).Select(t => t with { Tenant = null })],
        DomainLists = s.DomainLists is null ? null : [.. s.DomainLists.Where(l => l.Tenant == tenant).Select(l => l with { Tenant = null })]
    };

    private static IResult Versioned<T>(HttpContext http, T value, Func<T, int> version)
    {
        http.Response.Headers.ETag = $"\"{version(value)}\"";
        return Results.Ok(value);
    }

    /// <summary><c>If-Match: "3"</c> (or <c>3</c>): the version the caller last saw. Absent means "don't check".</summary>
    private static int? IfMatch(HttpContext http)
    {
        var raw = http.Request.Headers.IfMatch.ToString().Replace("W/", "").Trim().Trim('"');
        if (raw.Length == 0 || raw == "*") return null;
        return int.TryParse(raw, out var v) ? v : throw new RegistryException(400, "INVALID_IF_MATCH", "If-Match must be the item's version, e.g. \"3\".");
    }

    public static void UseRegistryProblems(this IApplicationBuilder app) => app.Use(async (http, next) =>
    {
        try { await next(http); }
        catch (RegistryException e) when (!http.Response.HasStarted)
        {
            var extensions = new Dictionary<string, object?> { ["code"] = e.Code };
            if (e.Errors is { Count: > 0 }) extensions["errors"] = e.Errors;
            await Results.Problem(e.Message, statusCode: e.Status, title: e.Code, extensions: extensions).ExecuteAsync(http);
        }
    });
}

public sealed record NewAgent(string Id, string Description, string Owner, AgentAutonomy Autonomy, int RiskTier,
    EnforcementMode Enforcement = EnforcementMode.Enforce, DateOnly? ReviewBy = null, AgentLimits? Limits = null,
    string[]? DelegatesTo = null, int? MaxDelegationDepth = null, A2aBinding? A2a = null)
{
    public AgentSpec Spec => new() { Description = Description, Owner = Owner, Autonomy = Autonomy, RiskTier = RiskTier, Enforcement = Enforcement, ReviewBy = ReviewBy, Limits = Limits,
        DelegatesTo = DelegatesTo ?? [], MaxDelegationDepth = MaxDelegationDepth, A2a = A2a };
}

public sealed record AgentSpecBody(string Description, string Owner, AgentAutonomy Autonomy, int RiskTier,
    EnforcementMode Enforcement = EnforcementMode.Enforce, DateOnly? ReviewBy = null, string? Reason = null, AgentLimits? Limits = null,
    string[]? DelegatesTo = null, int? MaxDelegationDepth = null, A2aBinding? A2a = null)
{
    public AgentSpec ToSpec() => new() { Description = Description, Owner = Owner, Autonomy = Autonomy, RiskTier = RiskTier, Enforcement = Enforcement, ReviewBy = ReviewBy, Limits = Limits,
        DelegatesTo = DelegatesTo ?? [], MaxDelegationDepth = MaxDelegationDepth, A2a = A2a };
}

public static class RegistryStartup
{
    /// <summary>
    /// Applies migrations and imports the git manifests into each tenant's registry that is still empty (the default
    /// tenant's, and those in <see cref="RegistryServiceOptions.Tenants"/>). Retries while PostgreSQL starts.
    /// </summary>
    public static async Task MigrateAndSeedAsync(IServiceProvider services, ILogger logger, CancellationToken ct)
    {
        var o = services.GetRequiredService<IOptions<RegistryServiceOptions>>().Value;
        var env = services.GetRequiredService<IHostEnvironment>();
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                await using (var scope = services.CreateAsyncScope())
                {
                    var db = scope.ServiceProvider.GetRequiredService<RegistryDbContext>();
                    if (o.MigrateOnStartup) await db.Database.MigrateAsync(ct);
                }
                if (!o.SeedFromManifests) return;
                var seeds = new List<(string Tenant, TenantManifests Paths)>
                {
                    (Tenancy.Default, new TenantManifests { AgentsPath = o.AgentsPath, ToolsPath = o.ToolsPath, DomainsPath = o.DomainsPath })
                };
                seeds.AddRange(o.Tenants.Where(t => t.Key != Tenancy.Default).Select(t => (t.Key, t.Value)));
                foreach (var (tenant, paths) in seeds)
                {
                    await using var scope = services.CreateAsyncScope();
                    scope.ServiceProvider.GetRequiredService<TenantScope>().Use(tenant);
                    var registry = scope.ServiceProvider.GetRequiredService<RegistryService>();
                    if (!await registry.IsEmptyAsync(ct)) continue;
                    string Path(string p) => JsonFileRegistry.Resolve(env.ContentRootPath, p);
                    var set = new ManifestSet(
                        JsonFileRegistry.Load<AgentDescriptor>(Path(paths.AgentsPath)),
                        JsonFileRegistry.Load<ToolDescriptor>(Path(paths.ToolsPath)),
                        paths.DomainsPath is { } d && File.Exists(Path(d)) ? JsonFileRegistry.Load<DomainList>(Path(d)) : null);
                    var result = await registry.ApplyAsync(set, "gitops:seed", ct);
                    logger.LogInformation("Registry of tenant {Tenant} seeded from manifests: {Result}", tenant, result);
                }
                return;
            }
            catch (Exception ex) when (ex is not OperationCanceledException && ex is not RegistryException && attempt < 30)
            {
                logger.LogWarning("Registry database not ready (attempt {Attempt}): {Error}", attempt, ex.Message);
                await Task.Delay(TimeSpan.FromSeconds(2), ct);
            }
        }
    }
}
