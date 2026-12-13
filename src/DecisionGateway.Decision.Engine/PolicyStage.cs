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
public sealed class PolicyStage(IPolicyEngine engine, IOptions<BusinessHoursOptions> hours, DecisionMetrics? metrics = null) : IDecisionStage
{
    public string Name => "Policy";
    public int Order => 620;

    public ValueTask<StageResult> EvaluateAsync(DecisionContext ctx, CancellationToken ct) => ValueTask.FromResult(Evaluate(ctx));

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
        StageResult outcome = answer switch
        {
            PolicyAnswers.Allow => StageResult.Ok($"bundle {result.BundleVersion}{shadowNote}"),
            PolicyAnswers.Approval => new StageResult.EscalateResult(DecisionOutcome.RequireApproval,
                new Reason(Code(rules[0]), string.Join(" ", rules.Select(r => r.Message ?? $"Policy '{r.Id}' needs approval.")))),
            _ when result.Errors.Count > 0 => StageResult.Deny("POLICY.EVALUATION_ERROR", "Policy evaluation failed; failing closed: " + result.Errors[0]),
            _ when rules.Count > 0 => StageResult.Deny(Code(rules[0]), rules[0].Message ?? $"Policy '{rules[0].Id}' forbids this call."),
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
            ["riskTier"] = agent.RiskTier,
            ["owner"] = agent.Owner
        };
        if (agent.MaxClassification is { } max) agentAttrs["maxClassification"] = (int)max;
        var toolAttrs = new JsonObject
        {
            ["riskTier"] = tool.RiskTier,
            ["sideEffect"] = tool.SideEffect.ToString().ToLowerInvariant(),
            ["owner"] = tool.Owner
        };
        if (tool.Classification is { } cls) toolAttrs["classification"] = (int)cls;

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
