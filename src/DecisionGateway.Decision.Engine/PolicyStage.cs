using System.Globalization;
using System.Text.Json.Nodes;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Decision.Engine;

/// <summary>When tier-3 tools count as "within business hours" for the policies (<c>Gateway:Policy:BusinessHours</c>).</summary>
public sealed class BusinessHoursOptions
{
    public const string Section = "Gateway:Policy:BusinessHours";

    /// <summary>IANA or Windows time zone id. <c>UTC</c> needs no time-zone data in the container.</summary>
    public string TimeZone { get; set; } = "UTC";

    /// <summary>First business hour (0-23), inclusive.</summary>
    public int Start { get; set; } = 8;

    /// <summary>End hour (1-24), exclusive. Start 0 and End 24 on all days means "always".</summary>
    public int End { get; set; } = 18;

    /// <summary>Business days. Empty (the default): Monday to Friday. (Left empty so configured days replace, not add to, the default.)</summary>
    public DayOfWeek[] Days { get; set; } = [];

    internal static readonly DayOfWeek[] Weekdays =
        [DayOfWeek.Monday, DayOfWeek.Tuesday, DayOfWeek.Wednesday, DayOfWeek.Thursday, DayOfWeek.Friday];

    internal bool IsBusinessDay(DayOfWeek day) => (Days.Length > 0 ? Days : Weekdays).Contains(day);

    internal TimeZoneInfo Zone() =>
        TimeZone is "UTC" or "Etc/UTC" ? TimeZoneInfo.Utc : TimeZoneInfo.FindSystemTimeZoneById(TimeZone);
}

/// <summary>
/// Stage 6b: gateway-wide contextual policy (Cedar, P2.7). Runs after argument rules, before step-up and budgets.
/// A matching forbid denies; one marked <c>@advice("RequireApproval")</c> asks for approval instead. Shadow policies
/// never change the decision: their matches are counted and recorded as "would deny". Fails closed: no bundle, or
/// any evaluation error, is a deny.
/// </summary>
public sealed class PolicyStage(IPolicyEngine engine, IOptions<BusinessHoursOptions> hours, DecisionMetrics? metrics = null, IRunLedger? ledger = null) : IDecisionStage
{
    public string Name => "Policy";
    public int Order => 620;

    public async ValueTask<StageResult> EvaluateAsync(DecisionContext ctx, CancellationToken ct)
    {
        // The run ledger (P3.4): was this run, or this agent for this user lately, handed text that looked like instructions?
        // Unreadable means tainted: policy then asks a person rather than letting a possibly steered agent act.
        if (ledger is not null && ctx.Run is null) // the Risk stage (P3.6) may have read it already
        {
            try { ctx.Run = await ledger.GetAsync(ctx.RunKey, ct); }
            catch (Exception ex) when (ex is not OperationCanceledException) { ctx.Run = new RunState(true, ["unknown (run ledger unavailable)"]); }
        }
        return Evaluate(ctx);
    }

    private StageResult Evaluate(DecisionContext ctx)
    {
        if (engine.ActiveVersion is null)
            return StageResult.Deny("POLICY.UNAVAILABLE", "No policy bundle is loaded; failing closed.");

        var request = BuildRequest(ctx, hours.Value);
        var result = engine.Evaluate(request);
        var tool = ctx.Tool!;

        foreach (var rule in result.WouldDeny)
            metrics?.PolicyWouldDeny(rule.Id, tool, ctx.Agent);
        string[]? wouldDeny = result.WouldDeny.Count > 0 ? [.. result.WouldDeny.Select(r => r.Id)] : null;
        var shadowNote = wouldDeny is null ? "" : $"; shadow would deny: {string.Join(", ", wouldDeny)}";

        var (answer, rules) = PolicyAnswers.Classify(result);
        if (answer is not PolicyAnswers.Allow)
            foreach (var rule in rules)
                metrics?.PolicyMatched(rule.Id, answer is PolicyAnswers.Approval ? "approval" : "deny", tool, ctx.Agent);
        StageResult outcome = answer switch
        {
            PolicyAnswers.Allow => StageResult.Ok($"bundle {result.BundleVersion}{shadowNote}"),
            PolicyAnswers.Approval => new StageResult.EscalateResult(DecisionOutcome.RequireApproval,
                new Reason(Code(rules[0]), string.Join(" ", rules.Select(r => Render(r.Message, ctx) ?? $"Policy '{r.Id}' needs approval.")))),
            _ when result.Errors.Count > 0 => StageResult.Deny("POLICY.EVALUATION_ERROR", "Policy evaluation failed; failing closed: " + result.Errors[0]),
            _ when rules.Count > 0 => StageResult.Deny(Code(rules[0]), Render(rules[0].Message, ctx) ?? $"Policy '{rules[0].Id}' forbids this call."),
            _ => StageResult.Deny("POLICY.NOT_PERMITTED", "No policy permits this call.")
        };

        ctx.Policy = new PolicyTrace
        {
            Bundle = result.BundleVersion,
            Request = request,
            Result = answer,
            Policies = [.. result.Determining.Select(r => r.Id)],
            WouldDeny = wouldDeny
        };
        return outcome;
    }

    /// <summary>
    /// Fills a policy message's placeholders, so the caller and the approver see why (P3.3): <c>{run.sources}</c> lists
    /// what tainted the run.
    /// </summary>
    public static string? Render(string? message, DecisionContext ctx) =>
        message?.Replace("{run.sources}", ctx.Run is { Sources.Count: > 0 } run ? string.Join(", ", run.Sources) : "an unknown source", StringComparison.Ordinal)
            .Replace("{risk.score}", ctx.Risk?.Score.ToString(CultureInfo.InvariantCulture) ?? "unknown", StringComparison.Ordinal)
            .Replace("{risk.signals}", ctx.Risk is { Signals.Count: > 0 } risk ? string.Join(", ", risk.Signals.Select(s => s.Code)) : "none", StringComparison.Ordinal);

    /// <summary><c>autonomous-irreversible</c> becomes <c>POLICY.AUTONOMOUS_IRREVERSIBLE</c>.</summary>
    public static string Code(PolicyRule rule) =>
        "POLICY." + new string([.. rule.Id.ToUpperInvariant().Select(c => char.IsAsciiLetterOrDigit(c) ? c : '_')]);

    public static PolicyRequest BuildRequest(DecisionContext ctx, BusinessHoursOptions hours)
    {
        var agent = ctx.Agent!;
        var tool = ctx.Tool!;
        var agentAttrs = new JsonObject
        {
            ["autonomy"] = agent.Autonomy.ToString().ToLowerInvariant(),
            // The weakest in the chain (P3.10): an agent gets nothing more through one that is trusted further.
            ["riskTier"] = ctx.Chain.Count > 0 ? ctx.Chain.Min(a => a.RiskTier) : agent.RiskTier,
            ["owner"] = agent.Owner
        };
        if ((ctx.Chain.Count > 0 ? ctx.ChainCeiling : agent.MaxClassification) is { } max) agentAttrs["maxClassification"] = (int)max;
        var toolAttrs = new JsonObject
        {
            ["riskTier"] = tool.RiskTier,
            ["sideEffect"] = tool.SideEffect.ToString().ToLowerInvariant(),
            ["owner"] = tool.Owner
        };
        if (tool.Classification is { } cls) toolAttrs["classification"] = (int)cls;
        if (tool.ExternalEgress) toolAttrs["externalEgress"] = true;   // only when set, so older decisions replay unchanged

        var local = TimeZoneInfo.ConvertTime(ctx.Now, hours.Zone());
        var weekday = local.DayOfWeek == DayOfWeek.Sunday ? 7 : (int)local.DayOfWeek;
        var within = hours.IsBusinessDay(local.DayOfWeek) && local.Hour >= hours.Start && local.Hour < hours.End;
        var context = new JsonObject
        {
            ["tenant"] = ctx.Principal.TenantId,
            ["delegated"] = ctx.Principal.IsDelegated,
            ["hour"] = local.Hour,
            ["weekday"] = weekday,
            ["withinBusinessHours"] = within
        };
        if (ctx.Principal.IsDelegated) context["user"] = ctx.Principal.Subject;
        if (ctx.Run is { Known: true } run)
        {
            // Left out when nothing is known, so decisions recorded before P3.4 replay unchanged.
            var runAttrs = new JsonObject
            {
                ["tainted"] = run.Tainted,
                ["sources"] = new JsonArray([.. run.Sources.Select(s => (JsonNode)s)])
            };
            if (run.MaxClassification is { } seen) runAttrs["maxClassification"] = (int)seen;
            context["run"] = runAttrs;
        }
        if (ctx.Risk is { } risk)
        {
            // The risk score (P3.6). Left out when risk scoring is off, so decisions recorded before it replay unchanged.
            context["risk"] = new JsonObject
            {
                ["score"] = risk.Score,
                ["signals"] = new JsonArray([.. risk.Signals.Select(s => (JsonNode)s.Code)])
            };
        }
        if (ctx.Guardrails.Count > 0)
        {
            // Only enforced flags count: shadow verdicts are watched, never acted on. Left out for tools without
            // guardrails, so decisions recorded before P3.1 replay unchanged.
            var flagged = ctx.Guardrails.Where(g => g is { Mode: GuardrailMode.Enforce, Verdict: GuardrailVerdict.Flag })
                .Select(g => g.Provider).Distinct().Order(StringComparer.Ordinal).ToArray();
            context["guardrails"] = new JsonObject
            {
                ["flagged"] = flagged.Length > 0,
                ["providers"] = new JsonArray([.. flagged.Select(p => (JsonNode)p)])
            };
        }

        return new PolicyRequest(
            new PolicyEntity("Agent", agent.Id, agentAttrs),
            PolicyRequest.InvokeAction,
            new PolicyEntity("Tool", tool.Id, toolAttrs),
            context);
    }
}
