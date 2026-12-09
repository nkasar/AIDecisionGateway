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
        return [.. reasons];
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
        if (before.Mcp != after.Mcp) reasons.Add(before.Mcp?.Pin != after.Mcp?.Pin ? "MCP pin changed" : "MCP binding changed");
        return [.. reasons];
    }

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
