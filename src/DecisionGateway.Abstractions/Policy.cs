using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace DecisionGateway.Abstractions;

/// <summary>Data classification ranks (0 public to 3 restricted), compared by the classification-ceiling policy.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<DataClassification>))]
public enum DataClassification { Public = 0, Internal = 1, Confidential = 2, Restricted = 3 }

/// <summary>One entity the policy engine sees: <c>Agent::"invoice-assistant"</c> or <c>Tool::"payments.pay"</c> with attributes.</summary>
public sealed record PolicyEntity(string Type, string Id, JsonObject Attrs);

/// <summary>What one decision asks the policy engine. Recorded in the audit, so a new bundle can be replayed against it.</summary>
public sealed record PolicyRequest(PolicyEntity Principal, string Action, PolicyEntity Resource, JsonObject Context)
{
    public const string InvokeAction = "Action::\"tool.invoke\"";
}

/// <summary>A policy in the active bundle with its annotations (<c>@id</c>, <c>@advice</c>, <c>@message</c>, <c>@mode</c>).</summary>
public sealed record PolicyRule(string Id, string Effect, IReadOnlyDictionary<string, string> Annotations)
{
    public const string RequireApprovalAdvice = "RequireApproval";

    public string? Advice => Annotations.TryGetValue("advice", out var a) ? a : null;
    public string? Message => Annotations.TryGetValue("message", out var m) ? m : null;
    public bool IsShadow => Annotations.TryGetValue("mode", out var m) && m == "shadow";
    public bool IsForbid => Effect == "forbid";
}

/// <param name="Allowed">The enforced policies allow the call.</param>
/// <param name="Determining">The policies that decided (the forbids that matched, or the permits).</param>
/// <param name="WouldDeny">Shadow policies that would have denied; they never change the decision.</param>
/// <param name="Errors">Evaluation errors. Cedar skips a policy that errors, so the stage treats any error as a deny.</param>
public sealed record PolicyResult(
    bool Allowed,
    IReadOnlyList<PolicyRule> Determining,
    IReadOnlyList<PolicyRule> WouldDeny,
    IReadOnlyList<string> Errors,
    string BundleVersion);

/// <summary>How a policy result maps onto the decision: allow, deny (a hard forbid, an error or no permit) or approval.</summary>
public static class PolicyAnswers
{
    public const string Allow = "allow", Deny = "deny", Approval = "approval";

    /// <summary>The answer and the policies behind it: the hard forbid when denied, every matching forbid when approval is needed.</summary>
    public static (string Answer, IReadOnlyList<PolicyRule> Rules) Classify(PolicyResult result)
    {
        if (result.Errors.Count > 0) return (Deny, []);
        if (result.Allowed) return (Allow, result.Determining);
        if (result.Determining.FirstOrDefault(r => r.IsForbid && r.Advice != PolicyRule.RequireApprovalAdvice) is { } hard) return (Deny, [hard]);
        var forbids = result.Determining.Where(r => r.IsForbid).ToList();
        return forbids.Count > 0 ? (Approval, forbids) : (Deny, []);
    }
}

/// <summary>Gateway-wide contextual policy (Cedar). Evaluation is synchronous and in-process.</summary>
public interface IPolicyEngine
{
    /// <summary>Version of the active bundle, or null when none could be loaded (the Policy stage then denies).</summary>
    string? ActiveVersion { get; }

    PolicyResult Evaluate(PolicyRequest request);
}

/// <summary>What the Policy stage asked and answered, kept in the audit record for replay.</summary>
public sealed record PolicyTrace
{
    public required string Bundle { get; init; }
    public required PolicyRequest Request { get; init; }

    /// <summary><c>allow</c>, <c>deny</c> or <c>approval</c>.</summary>
    public required string Result { get; init; }

    public string[] Policies { get; init; } = [];

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string[]? WouldDeny { get; init; }
}
