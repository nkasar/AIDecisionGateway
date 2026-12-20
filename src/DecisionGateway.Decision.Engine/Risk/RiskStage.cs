using System.Globalization;
using System.Text.Json;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Decision.Engine.Risk;

/// <summary>
/// Stage 3b: risk scoring v1 (P3.6). Right after the principal is known:
/// <list type="bullet">
/// <item>an agent paused after an error storm is refused for that user (<see cref="RiskCodes.ErrorStorm"/>);</item>
/// <item>otherwise the call gets a score from 0 to 100, the sum of its signals' points: a tool new for this agent, an
/// hour it is rarely active, a burst of calls against its usual peak, recent refusals and failures, a tainted run, and
/// an amount far above its usual. The score never decides alone: it is a fact for Cedar (<c>context.risk</c>), where a
/// policy can ask a person to approve a high-risk call, and it is audited with its signals.</item>
/// </list>
/// The live counters are best effort: if they can't be read, the signals that need them stay quiet and the pause
/// check is skipped (it is a brake on a misbehaving agent, not an access control; the kill switch is that).
/// </summary>
public sealed class RiskStage(IRiskCounters counters, RiskBaselines baselines, IOptions<RiskOptions> options, ILogger<RiskStage> logger,
    DecisionMetrics? metrics = null, IRunLedger? ledger = null) : IDecisionStage
{
    public string Name => "Risk";
    public int Order => 350;

    public async ValueTask<StageResult> EvaluateAsync(DecisionContext ctx, CancellationToken ct)
    {
        var o = options.Value;
        if (!o.Enabled || ctx.Agent is null || ctx.Tool is null) return StageResult.Continue;
        var agent = ctx.Agent.Id;
        var subject = ctx.Principal.Subject;

        RiskSnapshot? live = null;
        try { live = await counters.ForTenant(ctx.Principal.TenantId).SnapshotAsync(agent, subject, ctx.Now, o.ErrorWindow, ct); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Risk counters unavailable; scoring {Agent} without live signals", agent);
        }
        var (paused, stop) = (agent, live?.Pause);
        foreach (var other in ctx.Principal.Chain.Skip(1).Select(GatewayPrincipal.IdOf))
        {
            // P3.10: a paused agent doesn't go on through another. Unreadable counters don't stop calls (as above).
            if (stop is not null) break;
            try { (paused, stop) = (other, await counters.ForTenant(ctx.Principal.TenantId).GetPauseAsync(other, subject, ctx.Now, ct)); }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogWarning(ex, "Could not read whether {Agent} is paused", other); }
        }
        if (stop is { } pause)
            return StageResult.Deny(RiskCodes.ErrorStorm,
                $"{paused}'s calls for {subject} are paused until {pause.Until.UtcDateTime.ToString("u", CultureInfo.InvariantCulture)} after an error storm ({pause.Reason}). An operator can lift the pause.");

        // The run ledger (P3.4), read here for the tainted-run signal; the Policy stage reuses it.
        if (ledger is not null && ctx.Run is null)
        {
            try { ctx.Run = await ledger.GetAsync(ctx.RunKey, ct); }
            catch (Exception ex) when (ex is not OperationCanceledException) { ctx.Run = new RunState(true, ["unknown (run ledger unavailable)"]); }
        }

        var baseline = baselines.Get(ctx.Principal.TenantId, agent);
        ctx.Risk = Score(ctx, live, baseline, baselines.IsReady(baseline), o);
        metrics?.RiskScored(ctx.Risk, ctx.Tool, ctx.Agent);
        return StageResult.Ok(ctx.Risk.Signals.Count == 0
            ? "risk 0"
            : $"risk {ctx.Risk.Score}: {string.Join(", ", ctx.Risk.Signals.Select(s => s.Code))}");
    }

    public static RiskTrace Score(DecisionContext ctx, RiskSnapshot? live, AgentBaseline? baseline, bool ready, RiskOptions o)
    {
        var tool = ctx.Tool!.Id;
        var signals = new List<RiskSignal>();
        var amount = AmountOf(ctx.Request.Arguments, o.AmountArguments);

        if (ready && baseline is not null)
        {
            if (!baseline.Tools.ContainsKey(tool))
                signals.Add(new(RiskCodes.NewTool, o.NewToolPoints, $"{tool} is new for this agent (not used in the last {o.BaselineDays} days)."));
            var hour = ctx.Now.UtcDateTime.Hour;
            var share = baseline.Calls == 0 ? 0 : (double)baseline.Hours[hour] / baseline.Calls;
            if (share < o.OffHoursShare)
                signals.Add(new(RiskCodes.OffHours, o.OffHoursPoints, $"The agent is rarely active at {hour:00}:00 UTC ({share:P1} of its calls)."));
            if (amount is { } a && baseline.Amounts.TryGetValue(tool, out var usual) && usual.Count >= o.MinAmountSamples
                && usual.Median > 0 && a > usual.Median * o.AmountFactor)
                signals.Add(new(RiskCodes.HighAmount, o.HighAmountPoints,
                    $"Amount {a.ToString(CultureInfo.InvariantCulture)} is far above the usual {usual.Median.ToString(CultureInfo.InvariantCulture)} for {tool} (95th percentile {usual.P95.ToString(CultureInfo.InvariantCulture)})."));
        }

        if (live is not null)
        {
            var burstAt = ready && baseline is not null
                ? Math.Max(o.BurstMinimum, baseline.PeakPerMinute * o.BurstFactor)
                : o.BurstWithoutBaseline;
            if (live.CallsLastMinute > burstAt)
                signals.Add(new(RiskCodes.Burst, o.BurstPoints,
                    $"{live.CallsLastMinute} calls in the last minute (usual peak {(baseline?.PeakPerMinute ?? 0).ToString("0.#", CultureInfo.InvariantCulture)})."));
            if (live.Errors >= o.RecentErrors)
                signals.Add(new(RiskCodes.RecentErrors, o.RecentErrorsPoints,
                    $"{live.Errors} refusals or failed tool calls in the last {o.ErrorWindow.TotalMinutes:0} minutes."));
        }

        if (ctx.Run is { Tainted: true } run)
            signals.Add(new(RiskCodes.TaintedRun, o.TaintedRunPoints, $"The run was given untrusted content ({string.Join(", ", run.Sources)})."));

        return new RiskTrace(Math.Min(100, signals.Sum(s => s.Points)), signals, ready, amount);
    }

    /// <summary>The first amount argument that is a number (or a string holding one).</summary>
    public static decimal? AmountOf(IReadOnlyDictionary<string, JsonElement> arguments, IEnumerable<string> names)
    {
        foreach (var name in names)
        {
            if (!arguments.TryGetValue(name, out var v)) continue;
            if (v.ValueKind == JsonValueKind.Number && v.TryGetDecimal(out var d)) return d;
            if (v.ValueKind == JsonValueKind.String && decimal.TryParse(v.GetString(), NumberStyles.Number, CultureInfo.InvariantCulture, out var s)) return s;
        }
        return null;
    }
}
