using DecisionGateway.Abstractions;

namespace DecisionGateway.Registry.Api.Domain;

/// <summary>What an agent owner edits (grants are separate: see <see cref="Data.GrantRow"/>).</summary>
public sealed record AgentSpec
{
    public string Description { get; init; } = "";
    public string Owner { get; init; } = "";
    public AgentAutonomy Autonomy { get; init; }
    public int RiskTier { get; init; }
    public EnforcementMode Enforcement { get; init; } = EnforcementMode.Enforce;
    public DateOnly? ReviewBy { get; init; }
    public AgentLimits? Limits { get; init; }

    /// <summary>Highest data classification the agent may touch (P2.7); unset: no ceiling.</summary>
    public DataClassification? MaxClassification { get; init; }

    /// <summary>Whether its tokens must be DPoP-bound (P2.8); unset: from risk tier 2.</summary>
    public bool? RequireDpop { get; init; }

    /// <summary>Agents it may ask to act for it (P3.5), kept sorted and without repeats.</summary>
    public string[] DelegatesTo { get => _delegatesTo; init => _delegatesTo = [.. (value ?? []).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)]; }
    private readonly string[] _delegatesTo = [];

    /// <summary>Most hops in a chain it is in (P3.5); unset: 2.</summary>
    public int? MaxDelegationDepth { get; init; }

    /// <summary>How other agents reach it, and the agent card reviewed (P3.5).</summary>
    public A2aBinding? A2a { get; init; }

    // A record compares arrays by reference; an edit that changes nothing must compare equal.
    public bool Equals(AgentSpec? other) => other is not null
        && (Description, Owner, Autonomy, RiskTier, Enforcement, ReviewBy, Limits, MaxClassification, RequireDpop, MaxDelegationDepth)
           == (other.Description, other.Owner, other.Autonomy, other.RiskTier, other.Enforcement, other.ReviewBy, other.Limits, other.MaxClassification, other.RequireDpop, other.MaxDelegationDepth)
        && DelegatesTo.SequenceEqual(other.DelegatesTo, StringComparer.Ordinal) && A2a == other.A2a;

    public override int GetHashCode() => HashCode.Combine(Description, Owner, Autonomy, RiskTier, Limits, MaxClassification, DelegatesTo.Length, MaxDelegationDepth);
}

/// <summary>Pure registry rules: lifecycle transitions and which edits need a fresh review.</summary>
public static class Rules
{
    public static string[] AgentExpansions(AgentSpec before, AgentSpec after)
    {
        var reasons = new List<string>();
        if (after.RiskTier > before.RiskTier) reasons.Add($"risk tier raised {before.RiskTier} -> {after.RiskTier}");
        if (before.Autonomy == AgentAutonomy.Delegated && after.Autonomy == AgentAutonomy.Autonomous) reasons.Add("now autonomous");
        if (before.Enforcement == EnforcementMode.Enforce && after.Enforcement == EnforcementMode.Shadow) reasons.Add("enforcement relaxed to Shadow");
        var a = before.Limits ?? new AgentLimits(); var b = after.Limits ?? new AgentLimits();
        if (Loosened(a.RatePerMinute, b.RatePerMinute) || Loosened(a.CostPerDayUsd, b.CostPerDayUsd) || Loosened(a.CostPerRunUsd, b.CostPerRunUsd)
            || Loosened(a.MaxCallsPerRun, b.MaxCallsPerRun) || Loosened(a.MaxRunMinutes, b.MaxRunMinutes))
            reasons.Add("limits raised or removed");
        if (after.MaxClassification is not { } ceiling ? before.MaxClassification is not null : before.MaxClassification is { } old && ceiling > old)
            reasons.Add("classification ceiling raised or removed");
        if ((before.RequireDpop ?? before.RiskTier >= 2) && !(after.RequireDpop ?? after.RiskTier >= 2))
            reasons.Add("DPoP no longer required");
        if (after.DelegatesTo.Except(before.DelegatesTo, StringComparer.Ordinal).ToList() is { Count: > 0 } added)
            reasons.Add($"may now ask {string.Join(", ", added)} to act for it");
        if ((after.MaxDelegationDepth ?? AgentDescriptor.DefaultMaxDelegationDepth) > (before.MaxDelegationDepth ?? AgentDescriptor.DefaultMaxDelegationDepth))
            reasons.Add("delegation depth raised");
        // Like an MCP pin: a new card is new text other agents' models will read, so it is reviewed.
        if (after.A2a is { } card && before.A2a != card)
            reasons.Add(before.A2a is null ? "now reachable by other agents (A2A)" : before.A2a.Pin != card.Pin ? "A2A card pin changed" : "A2A binding changed");
        return [.. reasons];
    }

    /// <summary>A limit is loosened when it goes up, or goes away (unset or 0, both meaning "no limit").</summary>
    private static bool Loosened(decimal? before, decimal? after) =>
        before is > 0 && (after is null or <= 0 || after > before);

    private static bool Loosened(int? before, int? after) => Loosened((decimal?)before, (decimal?)after);

    private static bool ToolLimitsLoosened(ToolDescriptor before, ToolDescriptor after)
    {
        // Compared as enforced, so dropping a value that only repeated the tier default changes nothing.
        var a = ToolLimits.Effective(before); var b = ToolLimits.Effective(after);
        return Loosened(a.RatePerMinute, b.RatePerMinute) || Loosened(a.DailyQuota, b.DailyQuota) || Loosened(a.MonthlyQuota, b.MonthlyQuota)
            || Loosened(a.LoopMaxRepeats, b.LoopMaxRepeats) || (b.LoopWindowSeconds < a.LoopWindowSeconds)
            // A lower cost lets an agent make more calls within its cost budget.
            || (a.CostUsd is > 0 && (b.CostUsd is null or <= 0 || b.CostUsd < a.CostUsd));
    }

    /// <summary>
    /// Tool edits that could widen access or change what actually gets called. Tightening (a higher tier, Shadow to
    /// Enforce, a new rule or scope) needs no review; anything else that touches the contract does.
    /// </summary>
    public static string[] ToolExpansions(ToolDescriptor before, ToolDescriptor after)
    {
        var reasons = new List<string>();
        if (after.RiskTier < before.RiskTier) reasons.Add($"risk tier lowered {before.RiskTier} -> {after.RiskTier} (more agents qualify)");
        if (after.SideEffect != before.SideEffect) reasons.Add($"side effect changed {before.SideEffect} -> {after.SideEffect}");
        if (before.Enforcement == EnforcementMode.Enforce && after.Enforcement == EnforcementMode.Shadow) reasons.Add("enforcement relaxed to Shadow");
        if (before.RequiredScopes.Except(after.RequiredScopes).Any()) reasons.Add("required scope removed");
        if (before.RequiredArguments.Except(after.RequiredArguments).Any()) reasons.Add("required argument removed");
        if (before.ArgumentRules.Except(after.ArgumentRules, RuleComparer.Instance).Any()) reasons.Add("argument rule removed or loosened");
        if (!Same(before.Resource, after.Resource)) reasons.Add("resource binding changed");
        if (before.Http != after.Http) reasons.Add("HTTP binding changed");
        if (ApprovalLoosened(before.Approval, after.Approval)) reasons.Add("approval policy loosened (approvers changed or waits longer)");
        if (ToolLimitsLoosened(before, after)) reasons.Add("limits raised, removed or made cheaper");
        if (StepUpLoosened(StepUpPolicy.Effective(before), StepUpPolicy.Effective(after))) reasons.Add("step-up turned off, weakened or allowed an older sign-in");
        if (before.Mcp != after.Mcp) reasons.Add(before.Mcp?.Pin != after.Mcp?.Pin ? "MCP pin changed" : "MCP binding changed");
        reasons.AddRange(GuardrailsLoosened(before.Guardrails, after.Guardrails));
        // P3.3: what feeds the run ledger and the information-flow policies.
        if (before.OutputTrust == OutputTrust.Untrusted && after.OutputTrust == OutputTrust.Trusted) reasons.Add("results marked trusted (runs are no longer tainted by them)");
        if (before.ExternalEgress && !after.ExternalEgress) reasons.Add("no longer marked as sending data outside the company");
        if (before.Classification is { } was && (after.Classification is not { } now || now < was)) reasons.Add($"classification lowered from {was}");
        if ((after.Guardrails?.OutputMaxBytes ?? OutputObligations.DefaultMaxBytes) > (before.Guardrails?.OutputMaxBytes ?? OutputObligations.DefaultMaxBytes)
            && after.Guardrails?.Output.Length > 0)
            reasons.Add("larger results allowed (outputMaxBytes)");
        return [.. reasons];
    }

    /// <summary>
    /// Guardrail edits that check less (P3.1): a provider removed, Enforce relaxed to Shadow, fewer arguments checked,
    /// or its settings changed (a schema can be loosened in many ways, so any change is reviewed). Adding a provider,
    /// checking more arguments or Shadow to Enforce needs no review.
    /// </summary>
    internal static IEnumerable<string> GuardrailsLoosened(ToolGuardrails? before, ToolGuardrails? after)
    {
        foreach (var (phase, a, b) in new[] { ("input", before?.Input ?? [], after?.Input ?? []), ("output", before?.Output ?? [], after?.Output ?? []) })
        {
            foreach (var was in a)
            {
                var now = b.FirstOrDefault(u => u.Provider == was.Provider);
                if (now is null) { yield return $"{phase} guardrail {was.Provider} removed"; continue; }
                if (was.Mode == GuardrailMode.Enforce && now.Mode == GuardrailMode.Shadow) yield return $"{phase} guardrail {was.Provider} relaxed to Shadow";
                // An empty list means every argument.
                if (now.Arguments.Length > 0 && (was.Arguments.Length == 0 || was.Arguments.Except(now.Arguments).Any()))
                    yield return $"{phase} guardrail {was.Provider} checks fewer arguments";
                if (!SameSettings(was.Settings, now.Settings)) yield return $"{phase} guardrail {was.Provider} settings changed";
            }
        }
    }

    private static bool SameSettings(System.Text.Json.JsonElement? a, System.Text.Json.JsonElement? b) =>
        a is null || a.Value.ValueKind == System.Text.Json.JsonValueKind.Undefined
            ? b is null || b.Value.ValueKind == System.Text.Json.JsonValueKind.Undefined
            : b is not null && System.Text.Json.Nodes.JsonNode.DeepEquals(System.Text.Json.Nodes.JsonNode.Parse(a.Value.GetRawText()), System.Text.Json.Nodes.JsonNode.Parse(b.Value.GetRawText()));

    private static bool StepUpLoosened(StepUpPolicy a, StepUpPolicy b) =>
        a.Required && (!b.Required || AuthStrength.Rank(b.Acr) < AuthStrength.Rank(a.Acr) || b.MaxAgeSeconds > a.MaxAgeSeconds);

    /// <summary>Who may approve is a security decision: any change of approvers, or a longer wait, needs review.</summary>
    private static bool ApprovalLoosened(ApprovalPolicy? a, ApprovalPolicy? b)
    {
        a ??= ApprovalPolicy.Default; b ??= ApprovalPolicy.Default;
        return !a.Approvers.Order().SequenceEqual(b.Approvers.Order()) || b.ExpiresAfterMinutes > a.ExpiresAfterMinutes;
    }

    private static bool Same(ResourceBinding? a, ResourceBinding? b) =>
        a is null ? b is null : b is not null && a.Type == b.Type && a.IdArgument == b.IdArgument && a.Relation == b.Relation
            && a.ConditionArguments.Count == b.ConditionArguments.Count && !a.ConditionArguments.Except(b.ConditionArguments).Any();

    private sealed class RuleComparer : IEqualityComparer<ArgumentRule>
    {
        public static readonly RuleComparer Instance = new();
        public bool Equals(ArgumentRule? x, ArgumentRule? y) =>
            x is not null && y is not null && x.Argument == y.Argument && x.Type == y.Type && x.Min == y.Min && x.Max == y.Max
            && x.MaxTotal == y.MaxTotal && (x.MaxTotal is null || x.EffectiveTotalHours == y.EffectiveTotalHours)
            && x.OnViolation == y.OnViolation && (x.Allowed ?? []).SequenceEqual(y.Allowed ?? []);
        public int GetHashCode(ArgumentRule r) => HashCode.Combine(r.Argument, r.Type);
    }

    public static bool CanApprove(LifecycleStatus s) => s is LifecycleStatus.Draft or LifecycleStatus.PendingReview;
    public static bool CanSubmit(LifecycleStatus s) => s is LifecycleStatus.Draft;
    public static bool CanSuspend(LifecycleStatus s) => s is LifecycleStatus.Approved;
    public static bool CanReactivate(LifecycleStatus s) => s is LifecycleStatus.Suspended;
    public static bool CanEdit(LifecycleStatus s) => s is not LifecycleStatus.Retired;

    /// <summary>Status after an edit: a capability-expanding edit sends an approved or suspended item back to review.</summary>
    public static LifecycleStatus AfterEdit(LifecycleStatus current, bool expands) =>
        expands && current is LifecycleStatus.Approved or LifecycleStatus.Suspended ? LifecycleStatus.PendingReview : current;
}
