using System.Text.Json.Serialization;

namespace DecisionGateway.Abstractions;

[JsonConverter(typeof(JsonStringEnumConverter<AgentAutonomy>))]
public enum AgentAutonomy { Delegated, Autonomous }

[JsonConverter(typeof(JsonStringEnumConverter<LifecycleStatus>))]
public enum LifecycleStatus { Draft, PendingReview, Approved, Suspended, Retired }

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

    /// <summary>Highest data classification the agent may touch (P2.7 classification-ceiling policy). Unset: no ceiling.</summary>
    public DataClassification? MaxClassification { get; init; }

    /// <summary>
    /// Tools this agent is granted (OpenFGA <c>agent:x allowed_agent tool:y</c>). The manifest is the source of
    /// truth: the PDP syncs these grants at startup, adding missing ones and removing any not listed here.
    /// Only Approved agents get grants.
    /// </summary>
    public string[] Tools { get; init; } = [];

    /// <summary>Rate, cost and run limits across all the agent's tools. Unset: no agent-wide limits.</summary>
    public AgentLimits? Limits { get; init; }

    /// <summary>
    /// Whether the agent's tokens must be DPoP-bound (P2.8): the STS refuses unbound tokens and the decision service
    /// denies calls made with one. Unset: required from risk tier 2 (<see cref="Dpop.RequiredFor"/>).
    /// </summary>
    public bool? RequireDpop { get; init; }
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

/// <summary>
/// How an MCP tool is reached through the gateway MCP proxy. Agents see the tool under its registry id;
/// the proxy calls <see cref="Tool"/> on upstream <see cref="Server"/> with a token for <see cref="Audience"/>.
/// </summary>
public sealed record McpBinding
{
    /// <summary>Upstream MCP server name, configured on the MCP proxy (<c>McpProxy:Servers</c>).</summary>
    public required string Server { get; init; }

    /// <summary>Tool name on the upstream server, e.g. <c>pay_invoice</c>.</summary>
    public required string Tool { get; init; }

    /// <summary>Audience of the downstream tool token, e.g. <c>tool:payments-mcp</c>.</summary>
    public required string Audience { get; init; }

    /// <summary>
    /// sha256 of the upstream tool's name, description and input schema as reviewed. If the server starts
    /// advertising anything else (a changed description is how tool poisoning works), the proxy hides the tool.
    /// </summary>
    public string? Pin { get; init; }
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
    public McpBinding? Mcp { get; init; }
    public LifecycleStatus Status { get; init; } = LifecycleStatus.Approved;
    public EnforcementMode Enforcement { get; init; } = EnforcementMode.Enforce;

    /// <summary>Classification of the data the tool reads or returns (P2.7 policies). Unset: not classified.</summary>
    public DataClassification? Classification { get; init; }

    /// <summary>Who approves calls that need a human (argument rules with RequireApproval). Default: role gateway.approver, 60 minutes.</summary>
    public ApprovalPolicy? Approval { get; init; }

    /// <summary>Rate, quota, cost and loop limits. Anything unset comes from the risk tier's defaults.</summary>
    public ToolLimits? Limits { get; init; }

    /// <summary>When delegated calls need a recent MFA sign-in. Unset: tier-3 tools need MFA within 10 minutes.</summary>
    public StepUpPolicy? StepUp { get; init; }

    /// <summary>Content checks on arguments and results (P3.1). Unset: none.</summary>
    public ToolGuardrails? Guardrails { get; init; }
}

public interface IRegistry
{
    ValueTask<AgentDescriptor?> GetAgentAsync(string agentId, CancellationToken ct = default);
    ValueTask<ToolDescriptor?> GetToolAsync(string toolId, CancellationToken ct = default);
    ValueTask<IReadOnlyList<AgentDescriptor>> ListAgentsAsync(CancellationToken ct = default);
    ValueTask<IReadOnlyList<ToolDescriptor>> ListToolsAsync(CancellationToken ct = default);
}

/// <summary>
/// Raised by registry providers that can change while the process runs (the HTTP registry polling the registry
/// service). Consumers that derive state from the registry (FGA grants, proxy routes, MCP catalogue) rebuild on
/// <see cref="Changed"/>. File-based registries never change.
/// </summary>
public interface IRegistryChangeFeed
{
    /// <summary>Opaque version of the current snapshot (the registry service's ETag), or <c>file</c>.</summary>
    string Revision { get; }

    /// <summary>False until the first snapshot has loaded; lookups then find nothing (fail closed).</summary>
    bool IsLoaded { get; }

    event Action<string>? Changed;
}

/// <summary>What the registry service publishes at <c>GET /v1/snapshot</c>: everything enforcement needs.</summary>
public sealed record RegistrySnapshot(string Revision, IReadOnlyList<AgentDescriptor> Agents, IReadOnlyList<ToolDescriptor> Tools);
