using DecisionGateway.Abstractions;
using DecisionGateway.Decision.Engine.Risk;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Decision.Api;

/// <summary>What an enforcement point reports about a permitted call's tool (P3.6): only failures need reporting.</summary>
public sealed record ToolResultReport(bool Ok, int? Status = null, string? Error = null);

/// <summary>
/// Risk (P3.6): tool failures reported by the enforcement points, the agents' baselines, and error-storm pauses an
/// operator can lift.
/// </summary>
public static class RiskEndpoints
{
    public static void MapRiskEndpoints(this WebApplication app)
    {
        // An enforcement point reports that the tool of a call it let through failed (5xx, timeout, unreachable). With the
        // refusals, these make the recent-errors signal and error storms. Only enforcement points, with the agent's token,
        // for a decision made for that agent.
        app.MapPost("/v1/decisions/{id}/result", async (string id, ToolResultReport report, HttpContext http, IAuditSink audit,
            IRegistry registry, RiskMonitor monitor, CancellationToken ct) =>
        {
            var (pepOk, pep) = await PepAuth.ResolveAsync(http);
            if (!pepOk) return PepAuth.Rejected();
            if (pep is null)
                return Results.Json(new { error = "pep_required", error_description = $"Only an enforcement point may report a result: send {PepAuth.Header}." }, statusCode: 403);
            if (report.Ok) return Results.NoContent();

            var principal = PrincipalFactory.FromClaims(http.User)!;
            var decision = await audit.GetAsync(id, ct);
            if (decision is null || decision.Kind is not null || decision.Tenant != principal.TenantId || decision.Subject != principal.Subject
                || AuditKinds.AgentOf(decision) != principal.PrimaryAgent
                || decision.Decision is not (DecisionOutcome.Permit or DecisionOutcome.PermitWithObligations))
                return Results.NotFound(new { error = "unknown_decision", error_description = "No permitted decision with this id for this agent." });
            if (await registry.ForTenant(principal.TenantId).GetAgentAsync(GatewayPrincipal.IdOf(principal.PrimaryAgent!), ct) is not { } agent)
                return Results.NotFound(new { error = "unknown_agent" });

            var detail = report.Status is { } s ? $"HTTP {s}" : report.Error is { Length: > 0 } e ? e[..Math.Min(e.Length, 200)] : null;
            await monitor.ToolFailedAsync(principal.TenantId, agent, principal.Subject, decision.Tool, detail, ct);
            return Results.NoContent();
        }).RequireAuthorization("agent").WithName("ReportToolResult");

        var risk = app.MapGroup("/v1/risk");

        // The agents' baselines: what the risk signals compare with (shown on the agent's page in the portal).
        // P3.9: an admin sees their own tenant's agents.
        risk.MapGet("/baselines", (RiskBaselines b, HttpContext http) => Results.Ok(new
        {
            refreshedAt = b.RefreshedAt,
            agents = b.All.Where(x => x.Tenant == AdminCaller.From(http.User).Tenant).Select(x => View(x, b.IsReady(x)))
        })).RequireAuthorization(AdminAuth.AdminReadPolicy);
        risk.MapGet("/baselines/{agent}", (string agent, RiskBaselines b, HttpContext http, IOptions<RiskOptions> o) =>
        {
            var x = b.Get(AdminCaller.From(http.User).Tenant, GatewayPrincipal.IdOf(agent));
            return Results.Ok(new
            {
                agent = GatewayPrincipal.IdOf(agent),
                refreshedAt = b.RefreshedAt,
                ready = b.IsReady(x),
                needs = new { calls = o.Value.MinBaselineCalls, days = o.Value.MinBaselineDays, windowDays = o.Value.BaselineDays },
                baseline = x is null ? null : View(x, b.IsReady(x))
            });
        }).RequireAuthorization(AdminAuth.AdminReadPolicy);

        // P3.9: an admin sees and lifts the pauses of their own tenant.
        risk.MapGet("/pauses", async (IRiskCounters c, HttpContext http, TimeProvider clock, CancellationToken ct) =>
                Results.Ok(await c.ForTenant(AdminCaller.From(http.User).Tenant).PausesAsync(clock.GetUtcNow(), ct)))
            .RequireAuthorization(AdminAuth.AdminReadPolicy);

        // Lifting a pause turns an agent's calls back on: like releasing a kill switch, it needs a recent MFA sign-in
        // and is recorded first (no audit, no lift).
        risk.MapDelete("/pauses/{agent}", async (string agent, string subject, string? reason, HttpContext http, IRiskCounters c,
            IAuditSink audit, IOptions<AdminOptions> o, TimeProvider clock, ILoggerFactory logs, CancellationToken ct) =>
        {
            var caller = AdminCaller.From(http.User);
            if (caller.NeedsStepUp(AdminEndpoints.OperatorPolicy(o.Value), clock.GetUtcNow()) is { } challenge)
                return AdminEndpoints.StepUp(http, challenge, "Lifting a pause");
            c = c.ForTenant(caller.Tenant);
            var id = GatewayPrincipal.IdOf(agent);
            if (await c.GetPauseAsync(id, subject, clock.GetUtcNow(), ct) is not { } pause) return Results.NotFound();
            try
            {
                await audit.AppendAsync(RiskMonitor.PauseRecord(pause, "RISK.PAUSE_LIFTED", caller.Actor,
                    string.IsNullOrWhiteSpace(reason) ? "lifted; no reason given" : reason.Trim(), caller.Tenant), ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logs.CreateLogger(typeof(RiskEndpoints)).LogError(ex, "Could not audit lifting the pause of {Agent} for {Subject}", id, subject);
                return Results.Problem("The audit store is unavailable, so the pause stays.", statusCode: 503);
            }
            return await c.LiftAsync(id, subject, ct) ? Results.NoContent() : Results.NotFound();
        }).RequireAuthorization(AdminAuth.OperatorPolicy);
    }

    private static object View(AgentBaseline b, bool ready) => new
    {
        b.Agent, ready, b.From, b.To, b.Calls, b.ActiveDays, b.PeakPerMinute,
        tools = b.Tools.OrderByDescending(t => t.Value).Select(t => new { tool = t.Key, calls = t.Value }),
        hours = b.Hours,
        amounts = b.Amounts.Select(a => new { tool = a.Key, a.Value.Count, a.Value.Median, a.Value.P95, a.Value.Max })
    };
}
