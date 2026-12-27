using System.Globalization;
using System.Text.Json;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Decision.Engine.Risk;

/// <summary>
/// Watches decisions and failed tool calls (P3.6): counts each agent's calls for the burst signal, and its refusals and
/// failures per user for the recent-errors signal. Error storm (carried over from P2.4): <see cref="RiskOptions.StormThreshold"/>
/// of them within <see cref="RiskOptions.ErrorWindow"/> pause the agent for that user for <see cref="RiskOptions.PauseFor"/>;
/// the pause is audited and the agent's owner is told. Never fails or delays a decision for long: everything here is best effort.
/// </summary>
public sealed class RiskMonitor(IRiskCounters counters, IOptions<RiskOptions> options, IAuditSink audit, TimeProvider clock,
    ILogger<RiskMonitor> logger, DecisionMetrics? metrics = null, IOwnerAlerts? alerts = null, AuditBacklog? backlog = null)
{
    public async ValueTask ObserveAsync(DecisionContext ctx, DecisionResponse response, CancellationToken ct)
    {
        var o = options.Value;
        if (!o.Enabled || ctx.Agent is null) return;
        try
        {
            counters.ForTenant(ctx.Principal.TenantId).CountCall(ctx.Agent.Id, ctx.Now);
            if (response.Decision == DecisionOutcome.Deny && response.ShadowDecision is null && IsAgentError(response.Reasons))
                await CountErrorAsync(ctx.Principal.TenantId, ctx.Agent, ctx.Principal.Subject, ctx.Now, $"refused: {response.Reasons[0].Code}", ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Risk counters unavailable; decision {DecisionId} not counted", response.DecisionId);
        }
    }

    /// <summary>An enforcement point reports that a permitted call's tool failed (5xx, timeout, unreachable).</summary>
    public async ValueTask ToolFailedAsync(string tenant, AgentDescriptor agent, string subject, string tool, string? detail, CancellationToken ct)
    {
        if (!options.Value.Enabled) return;
        metrics?.ToolFailed(tool, agent);
        await CountErrorAsync(tenant, agent, subject, clock.GetUtcNow(), $"{tool} failed{(detail is null ? "" : ": " + detail)}", ct);
    }

    /// <summary>
    /// Refusals that say something about the agent. Not: the gateway's own trouble (unavailable services, engine
    /// errors, audit) or the pause itself, which would keep a paused agent paused.
    /// </summary>
    public static bool IsAgentError(IReadOnlyList<Reason> reasons) => reasons is [var first, ..] && !(
        first.Code == RiskCodes.ErrorStorm || first.Code.EndsWith(".UNAVAILABLE", StringComparison.Ordinal) || first.Code.EndsWith("_UNAVAILABLE", StringComparison.Ordinal)
        || first.Code.StartsWith("ENGINE.", StringComparison.Ordinal) || first.Code == "POLICY.EVALUATION_ERROR");

    private async ValueTask CountErrorAsync(string tenant, AgentDescriptor agent, string subject, DateTimeOffset now, string what, CancellationToken ct)
    {
        var o = options.Value;
        var tenantCounters = counters.ForTenant(tenant);
        var errors = await tenantCounters.CountErrorAsync(agent.Id, subject, now, o.ErrorWindow, ct);
        if (o.StormThreshold <= 0 || errors < o.StormThreshold || o.StormExempt.Contains(agent.Id, StringComparer.Ordinal)) return;

        var reason = $"{errors} refusals and failed tool calls in {o.ErrorWindow.TotalMinutes:0} minutes, the last {what}";
        var pause = new RiskPause(agent.Id, subject, reason, now, now + o.PauseFor);
        if (!await tenantCounters.PauseAsync(pause, ct)) return; // already paused: tell the owner once

        metrics?.ErrorStorm(agent);
        logger.LogWarning("Error storm: {Agent} paused for {Subject} until {Until} ({Reason})", agent.Id, subject, pause.Until, reason);
        var record = PauseRecord(pause, "RISK.PAUSED", "system:risk", tenant: tenant);
        try { await audit.AppendAsync(record, ct); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            var later = backlog?.TryKeep(record, ex) == true;
            logger.LogError(ex, "Could not audit the pause of {Agent} (written later: {Later})", agent.Id, later);
        }
        alerts?.Send(new OwnerAlert(agent.Owner, agent.Id, "error_storm",
            $"{agent.Id} paused for {subject} after an error storm",
            $"""
            The decision gateway paused {agent.Id}'s tool calls for {subject} until {pause.Until.UtcDateTime.ToString("u", CultureInfo.InvariantCulture)}.

            Why: {reason}.

            Every call it makes for {subject} is refused with {RiskCodes.ErrorStorm} until then. Look at its recent decisions in the
            admin portal (Audit, agent {agent.Id}); an operator can lift the pause earlier (the agent's page in the portal, or DELETE /v1/risk/pauses).
            """));
    }

    /// <summary>The audit record of a pause or its lifting, in the decision audit's hash chain.</summary>
    /// <remarks>In the tenant's chain (P3.9).</remarks>
    public static AuditRecord PauseRecord(RiskPause pause, string code, string actor, string? note = null, string tenant = Tenancy.Default)
    {
        var args = new Dictionary<string, JsonElement>
        {
            ["agent"] = JsonSerializer.SerializeToElement(pause.Agent), ["subject"] = JsonSerializer.SerializeToElement(pause.Subject),
            ["until"] = JsonSerializer.SerializeToElement(pause.Until)
        };
        return new AuditRecord
        {
            DecisionId = "adm_" + Guid.CreateVersion7().ToString("N"),
            Timestamp = code == "RISK.PAUSED" ? pause.Since : DateTimeOffset.UtcNow,
            Tenant = tenant,
            Subject = actor,
            Actors = [pause.Agent.StartsWith("agent:", StringComparison.Ordinal) ? pause.Agent : "agent:" + pause.Agent],
            Tool = AuditKinds.RiskTool,
            Resource = $"pause:{pause.Agent}/{pause.Subject}",
            ArgumentsHash = CanonicalJson.Hash(args),
            Decision = code == "RISK.PAUSED" ? DecisionOutcome.Deny : DecisionOutcome.Permit,
            Reasons = [new Reason(code, note ?? pause.Reason, "Risk")],
            Kind = AuditKinds.Admin
        };
    }
}
