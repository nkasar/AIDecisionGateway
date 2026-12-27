using System.Text.Json;
using System.Text.RegularExpressions;
using DecisionGateway.Abstractions;
using Microsoft.AspNetCore.Mvc;
using DecisionGateway.Decision.Engine;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Decision.Api;

/// <summary>A user allows an agent to use some of its tools for them (P2.6).</summary>
public sealed record ConsentGrantRequest(string Agent, IReadOnlyList<string> Tools, ConsentKind Kind = ConsentKind.Standing,
    DateTimeOffset? ExpiresAt = null, string? Task = null);

public sealed record ConsentRevokeRequest(string? Reason);

/// <summary>A tool a user can allow an agent to use, for the Consent Center's grant form.</summary>
public sealed record ConsentableTool(string Id, string Description, int RiskTier, SideEffect SideEffect);

public sealed record ConsentableAgent(string Id, string Description, string Owner, IReadOnlyList<ConsentableTool> Tools);

/// <summary>
/// The Consent Center (P2.6). Users see which agents act for them, with which tools and until when, and give or
/// revoke consent; admins list consents per agent for review. Consents are OpenFGA tuples (<see cref="IConsentStore"/>),
/// so a change applies to the agent's next call; every change is recorded in the decision audit chain.
/// </summary>
public static partial class ConsentEndpoints
{
    public static void MapConsentEndpoints(this WebApplication app)
    {
        var me = app.MapGroup("/v1/me/consents").RequireAuthorization(AdminAuth.PersonPolicy);

        me.MapGet("/", async (HttpContext http, IConsentStore store, IRegistry registry, TimeProvider clock, CancellationToken ct) =>
        {
            var user = AdminCaller.From(http.User).Actor;
            return Results.Ok(new
            {
                user,
                consents = await store.ForTenant(PrincipalFactory.TenantOf(http.User)).ListAsync(user, null, clock.GetUtcNow(), ct),
                agents = await ConsentableAsync(registry.ForTenant(PrincipalFactory.TenantOf(http.User)), ct)
            });
        });

        me.MapPost("/", async (ConsentGrantRequest body, HttpContext http, IConsentStore store, IRegistry registry, IAuditSink audit, [FromServices] AuditBacklog? backlog,
            IOptions<AdminOptions> admin, IOptions<ConsentOptions> options, TimeProvider clock, ILoggerFactory logs, CancellationToken ct) =>
        {
            var caller = AdminCaller.From(http.User);
            var now = clock.GetUtcNow();
            var agents = await ConsentableAsync(registry.ForTenant(PrincipalFactory.TenantOf(http.User)), ct);
            if (agents.FirstOrDefault(a => a.Id == body.Agent) is not { } agent)
                return Problem(400, "CONSENT.UNKNOWN_AGENT", $"{body.Agent} is not an approved agent that acts for users.");
            var tools = (body.Tools ?? []).Distinct(StringComparer.Ordinal).ToList();
            if (tools.Count == 0) return Problem(400, "CONSENT.NO_TOOLS", "Name at least one tool.");
            var unknown = tools.Where(t => agent.Tools.All(x => x.Id != t)).ToList();
            if (unknown.Count > 0) return Problem(400, "CONSENT.UNKNOWN_TOOL", $"{agent.Id} cannot use {string.Join(", ", unknown)}.");

            DateTimeOffset? expires;
            string? task = null;
            switch (body.Kind)
            {
                case ConsentKind.Standing:
                    if (body.ExpiresAt is not null) return Problem(400, "CONSENT.INVALID", "A standing consent has no end; use TimeBound for one that ends.");
                    expires = null;
                    break;
                case ConsentKind.TimeBound:
                    if (body.ExpiresAt is not { } until || until <= now) return Problem(400, "CONSENT.INVALID", "A time-bound consent needs an end (expiresAt) in the future.");
                    expires = until;
                    break;
                case ConsentKind.Task:
                    if (body.Task is not { Length: > 0 and <= 128 } t || !TaskPattern().IsMatch(t))
                        return Problem(400, "CONSENT.INVALID", "A task-bound consent needs the task id (letters, digits, '.', '_', ':', '-'; at most 128).");
                    task = t;
                    var max = now.AddHours(options.Value.MaxTaskConsentHours);
                    expires = body.ExpiresAt is { } e ? (e <= now ? null : e < max ? e : max) : max;
                    if (expires is null) return Problem(400, "CONSENT.INVALID", "expiresAt must be in the future.");
                    break;
                default:
                    return Problem(400, "CONSENT.INVALID", "kind must be Standing, TimeBound or Task.");
            }

            // Letting an agent move money or send email for you is itself a high-risk act: it needs a recent MFA sign-in.
            if (agent.Tools.Where(x => tools.Contains(x.Id)).Any(x => x.RiskTier >= 3)
                && caller.NeedsStepUp(AdminEndpoints.OperatorPolicy(admin.Value), now) is { } challenge)
                return AdminEndpoints.StepUp(http, challenge, "Allowing an agent to use a tier-3 tool");

            var records = tools.Select(t => new ConsentRecord(caller.Actor, agent.Id, t, body.Kind, now, expires, task, true)).ToList();
            await store.ForTenant(PrincipalFactory.TenantOf(http.User)).GrantAsync(records, ct);
            var audited = await AdminEndpoints.TryAuditAsync(audit, Record(PrincipalFactory.TenantOf(http.User), caller.Actor, agent.Id, tools, "CONSENT.GRANTED",
                $"{body.Kind}{(expires is { } x ? $" until {x:u}" : "")}{(task is null ? "" : $" for task {task}")}", DecisionOutcome.Permit, now), logs, ct, backlog);
            return Results.Ok(new { consents = records, auditId = audited?.DecisionId });
        });

        // Revoke one tool.
        me.MapDelete("/{agent}/{tool}", async (string agent, string tool, HttpContext http, IConsentStore store, IAuditSink audit, [FromServices] AuditBacklog? backlog,
            TimeProvider clock, ILoggerFactory logs, CancellationToken ct) =>
        {
            var user = AdminCaller.From(http.User).Actor;
            var revoked = await store.ForTenant(PrincipalFactory.TenantOf(http.User)).RevokeAsync(user, agent, tool, ct);
            if (revoked.Count == 0) return Results.NotFound();
            await AdminEndpoints.TryAuditAsync(audit, Record(PrincipalFactory.TenantOf(http.User), user, agent, revoked, "CONSENT.REVOKED", "revoked by the user", DecisionOutcome.Deny, clock.GetUtcNow()), logs, ct, backlog);
            return Results.NoContent();
        });

        // Revoke the agent altogether: every tool, and the tokens it already holds for this user.
        me.MapPost("/{agent}:revoke", async (string agent, ConsentRevokeRequest? body, HttpContext http, IConsentStore store,
            ITokenRevocations tokens, IAuditSink audit, [FromServices] AuditBacklog? backlog, TimeProvider clock, ILoggerFactory logs, CancellationToken ct) =>
        {
            var user = AdminCaller.From(http.User).Actor;
            var now = clock.GetUtcNow();
            // Tokens first: even if OpenFGA is slow, the agent's tokens for this user stop working now.
            await tokens.ForTenant(PrincipalFactory.TenantOf(http.User)).RevokeAsync(user, $"agent:{agent}", now, ct);
            var revoked = await store.ForTenant(PrincipalFactory.TenantOf(http.User)).RevokeAsync(user, agent, null, ct);
            var audited = await AdminEndpoints.TryAuditAsync(audit, Record(PrincipalFactory.TenantOf(http.User), user, agent, revoked, "CONSENT.AGENT_REVOKED",
                string.IsNullOrWhiteSpace(body?.Reason) ? "revoked by the user, with the agent's tokens" : body.Reason.Trim(), DecisionOutcome.Deny, now), logs, ct, backlog);
            return Results.Ok(new { agent, tools = revoked, tokensRevokedBefore = now, auditId = audited?.DecisionId });
        });

        // ---- For admins: consents per agent, for review ----
        // An admin reviews their own tenant's consents (P3.9).
        app.MapGet("/v1/admin/consents", async (string? agent, string? user, IConsentStore store, System.Security.Claims.ClaimsPrincipal caller, TimeProvider clock, CancellationToken ct) =>
            Results.Ok(await store.ForTenant(PrincipalFactory.TenantOf(caller)).ListAsync(user, agent, clock.GetUtcNow(), ct)))
            .RequireAuthorization(AdminAuth.AdminReadPolicy);
    }

    /// <summary>Approved agents that act for users, with the approved tools they are granted.</summary>
    internal static async Task<IReadOnlyList<ConsentableAgent>> ConsentableAsync(IRegistry registry, CancellationToken ct)
    {
        var tools = (await registry.ListToolsAsync(ct)).Where(t => t.Status == LifecycleStatus.Approved).ToDictionary(t => t.Id);
        return (await registry.ListAgentsAsync(ct))
            .Where(a => a.Status == LifecycleStatus.Approved && a.Autonomy == AgentAutonomy.Delegated)
            .OrderBy(a => a.Id, StringComparer.Ordinal)
            .Select(a => new ConsentableAgent(a.Id, a.Description ?? "", a.Owner ?? "",
                a.Tools.Where(tools.ContainsKey).Select(t => tools[t]).Where(t => t.RiskTier <= a.RiskTier)
                    .Select(t => new ConsentableTool(t.Id, t.Description ?? "", t.RiskTier, t.SideEffect)).ToList()))
            .ToList();
    }

    /// <summary>A consent change in the decision audit chain: the user is the subject, the agent the actor.</summary>
    /// <remarks>In the user's tenant's chain (P3.9).</remarks>
    internal static AuditRecord Record(string tenant, string user, string agent, IReadOnlyList<string> tools, string code, string message, DecisionOutcome outcome, DateTimeOffset at)
    {
        var args = new Dictionary<string, JsonElement> { ["agent"] = JsonSerializer.SerializeToElement(agent), ["tools"] = JsonSerializer.SerializeToElement(tools) };
        return new AuditRecord
        {
            DecisionId = "adm_" + Guid.CreateVersion7().ToString("N"),
            Timestamp = at,
            Tenant = tenant,
            Subject = user,
            Actors = [$"agent:{agent}"],
            Tool = AuditKinds.ConsentTool,
            Resource = $"consent:{agent}/{string.Join(",", tools)}",
            ArgumentsHash = CanonicalJson.Hash(args),
            Decision = outcome,
            Reasons = [new Reason(code, message, "ConsentCenter")],
            Kind = AuditKinds.Admin
        };
    }

    private static IResult Problem(int status, string code, string message) =>
        Results.Problem(message, statusCode: status, extensions: new Dictionary<string, object?> { ["code"] = code });

    [GeneratedRegex("^[A-Za-z0-9._:-]+$")]
    private static partial Regex TaskPattern();
}
