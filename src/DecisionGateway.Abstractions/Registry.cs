using System.Text.Json.Serialization;

namespace DecisionGateway.Abstractions;

[JsonConverter(typeof(JsonStringEnumConverter<AgentAutonomy>))]
public enum AgentAutonomy { Delegated, Autonomous }

[JsonConverter(typeof(JsonStringEnumConverter<LifecycleStatus>))]
public enum LifecycleStatus { Draft, Approved, Suspended, Retired }

[JsonConverter(typeof(JsonStringEnumConverter<SideEffect>))]
public enum SideEffect { None, Reversible, Irreversible }

/// <summary>Shadow: decide and audit, but always let the call through (for onboarding a new tool or agent).</summary>
[JsonConverter(typeof(JsonStringEnumConverter<EnforcementMode>))]
public enum EnforcementMode { Enforce, Shadow }

[JsonConverter(typeof(JsonStringEnumConverter<RuleViolation>))]
public enum RuleViolation { Deny, RequireApproval }

public sealed record AgentDescriptor
{
    public required string Id { get; init; }
    public string Description { get; init; } = "";
    public string Owner { get; init; } = "";
    public AgentAutonomy Autonomy { get; init; }
    public int RiskTier { get; init; }
    public LifecycleStatus Status { get; init; } = LifecycleStatus.Draft;
    public EnforcementMode Enforcement { get; init; } = EnforcementMode.Enforce;
}

/// <summary>Maps tool arguments to the FGA object the call acts on.</summary>
public sealed record ResourceBinding
{
    /// <summary>FGA type, e.g. <c>invoice</c>.</summary>
    public required string Type { get; init; }

    /// <summary>Argument that holds the object id, e.g. <c>invoiceId</c>.</summary>
    public required string IdArgument { get; init; }

    /// <summary>FGA relation the principal needs on the object, e.g. <c>can_pay</c>.</summary>
    public required string Relation { get; init; }

    /// <summary>FGA condition parameter name to argument name, e.g. <c>amount</c> to <c>amount</c>.</summary>
    public Dictionary<string, string> ConditionArguments { get; init; } = new();
}

/// <summary>A declarative rule on one tool argument (Phase 0 stand-in for CEL rules).</summary>
public sealed record ArgumentRule
{
    public required string Argument { get; init; }

    /// <summary><c>number</c>, <c>string</c> or <c>emailDomain</c>.</summary>
    public required string Type { get; init; }

    public decimal? Min { get; init; }
    public decimal? Max { get; init; }
    public string[]? Allowed { get; init; }
    public RuleViolation OnViolation { get; init; } = RuleViolation.Deny;
    public string? Message { get; init; }
}

/// <summary>
/// How an HTTP tool is reached through the gateway proxy. Agents call <c>/tools{Path}</c> on the proxy;
/// it forwards to <see cref="Path"/> on <see cref="Cluster"/> with a token for <see cref="Audience"/>.
/// Route values (e.g. <c>{invoiceId}</c>) and top-level JSON body properties become decision arguments.
/// </summary>
public sealed record HttpBinding
{
    /// <summary>Upstream cluster name, configured on the proxy (<c>ReverseProxy:Clusters</c>).</summary>
    public required string Cluster { get; init; }
    public string Method { get; init; } = "GET";

    /// <summary>Upstream route template, e.g. <c>/invoices/{invoiceId}</c>.</summary>
    public required string Path { get; init; }

    /// <summary>Audience of the downstream tool token, e.g. <c>tool:invoices-api</c>.</summary>
    public required string Audience { get; init; }
}

public sealed record ToolDescriptor
{
    public required string Id { get; init; }
    public string Description { get; init; } = "";
    public string Owner { get; init; } = "";
    public int RiskTier { get; init; }
    public SideEffect SideEffect { get; init; }
    public string[] RequiredScopes { get; init; } = [];
    public string[] RequiredArguments { get; init; } = [];
    public ResourceBinding? Resource { get; init; }
    public ArgumentRule[] ArgumentRules { get; init; } = [];
    public HttpBinding? Http { get; init; }
    public LifecycleStatus Status { get; init; } = LifecycleStatus.Approved;
    public EnforcementMode Enforcement { get; init; } = EnforcementMode.Enforce;
}

public interface IRegistry
{
    ValueTask<AgentDescriptor?> GetAgentAsync(string agentId, CancellationToken ct = default);
    ValueTask<ToolDescriptor?> GetToolAsync(string toolId, CancellationToken ct = default);
    ValueTask<IReadOnlyList<AgentDescriptor>> ListAgentsAsync(CancellationToken ct = default);
    ValueTask<IReadOnlyList<ToolDescriptor>> ListToolsAsync(CancellationToken ct = default);
}
