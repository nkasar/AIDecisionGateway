using System.Text.Json.Serialization;

namespace DecisionGateway.Abstractions;

[JsonConverter(typeof(JsonStringEnumConverter<AgentAutonomy>))]
public enum AgentAutonomy { Delegated, Autonomous }

[JsonConverter(typeof(JsonStringEnumConverter<LifecycleStatus>))]
public enum LifecycleStatus { Draft, PendingReview, Approved, Suspended, Retired }

[JsonConverter(typeof(JsonStringEnumConverter<SideEffect>))]
public enum SideEffect { None, Reversible, Irreversible }

/// <summary>
/// Whether a tool's results can be trusted as instructions-free (P3.3). Untrusted: the tool returns content written
/// by outsiders (an inbound-email reader, a web fetch, a third-party document), so a permitted call taints the run.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<OutputTrust>))]
public enum OutputTrust { Trusted, Untrusted }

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

    /// <summary>
    /// Agents this agent may ask to act for it (P3.5, OpenFGA <c>agent:b can_delegate_to agent:a</c>): in a chain
    /// <c>act = [B, A]</c>, A must list B. Like <see cref="Tools"/>, the manifest is the source of truth, synced at startup.
    /// </summary>
    public string[] DelegatesTo { get; init; } = [];

    /// <summary>
    /// Most hops a chain this agent is in may have (P3.5): <c>[B, A]</c> is one hop. Every agent's limit holds, so the
    /// chain gets the smallest. Unset: <see cref="DefaultMaxDelegationDepth"/>.
    /// </summary>
    public int? MaxDelegationDepth { get; init; }

    /// <summary>How other agents reach this one through the A2A proxy (P3.5), and the card that was reviewed. Unset: it can't be asked.</summary>
    public A2aBinding? A2a { get; init; }

    public const int DefaultMaxDelegationDepth = 2;

    /// <summary>
    /// The tenant it belongs to (P3.9), set only in the registry snapshot; manifests never carry it: the tenant comes
    /// from whoever applies them.
    /// </summary>
    public string? Tenant { get; init; }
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

    /// <summary>
    /// What the argument may add up to over <see cref="EffectiveTotalHours"/>: one user's permitted calls to this tool on
    /// one resource, through any agent and including this one (<c>number</c> only). Stops a limit being avoided in parts.
    /// </summary>
    public decimal? MaxTotal { get; init; }

    /// <summary>The hours <see cref="MaxTotal"/> looks back over; 24 when not set.</summary>
    public int? TotalHours { get; init; }

    [JsonIgnore]
    public int EffectiveTotalHours => TotalHours ?? 24;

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

/// <summary>
/// How an agent is reached through the gateway A2A proxy (P3.5). Its agent card is read from
/// <c>{A2aProxy:Servers:server}/.well-known/agent-card.json</c> and must match <see cref="Pin"/>.
/// </summary>
public sealed record A2aBinding
{
    /// <summary>Upstream A2A server name, configured on the A2A proxy (<c>A2aProxy:Servers</c>).</summary>
    public required string Server { get; init; }

    /// <summary>
    /// sha256 of the agent card as reviewed (every field, canonical JSON). If the agent starts publishing another card (a
    /// changed description or skill is how one agent misleads another's model), the proxy refuses to send it anything.
    /// Unset: not reviewed, so not reachable.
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

    /// <summary>Untrusted: the results carry outsiders' content, and a permitted call taints the run (P3.3).</summary>
    public OutputTrust OutputTrust { get; init; } = OutputTrust.Trusted;

    /// <summary>The tool can send data outside the company, such as email to any address (P3.3 policies).</summary>
    public bool ExternalEgress { get; init; }

    /// <summary>
    /// The tenant it belongs to (P3.9), set only in the registry snapshot; manifests never carry it: the tenant comes
    /// from whoever applies them.
    /// </summary>
    public string? Tenant { get; init; }
}

/// <summary>The tenant of users, agents and data that name none (P3.9, ADR 0014): the deployment's first tenant.</summary>
public static class Tenancy
{
    public const string Default = "contoso";

    /// <summary>
    /// What a tenant's keys in a shared store (Redis) start with (P3.9). The default tenant keeps the keys it had before
    /// tenants, so an upgrade loses no counter, pause or revocation; another tenant's start with <c>t:{tenant}:</c>,
    /// which no key of the default tenant does.
    /// </summary>
    public static string KeyPrefix(string tenant) => tenant == Default ? "" : $"t:{tenant}:";

    /// <summary>
    /// The <c>tid</c> of a JWT, read without checking it: only for finding which tenant's registry to look a tool up
    /// in before the token is checked (an enforcement point routing a call). The decision is still made on the checked
    /// token, so a forged <c>tid</c> only finds another tenant's tool to be refused for. Default when there is none.
    /// </summary>
    public static string OfUncheckedToken(string? jwt)
    {
        var parts = jwt?.Split('.');
        if (parts is not { Length: 3 }) return Default;
        try
        {
            var payload = parts[1].Replace('-', '+').Replace('_', '/');
            payload = payload.PadRight(payload.Length + (4 - payload.Length % 4) % 4, '=');
            using var doc = System.Text.Json.JsonDocument.Parse(Convert.FromBase64String(payload));
            return doc.RootElement.TryGetProperty("tid", out var tid) && tid.ValueKind == System.Text.Json.JsonValueKind.String
                && tid.GetString() is { Length: > 0 } t ? t : Default;
        }
        catch (Exception ex) when (ex is FormatException or System.Text.Json.JsonException) { return Default; }
    }
}

public interface IRegistry
{
    /// <summary>
    /// The registry as one tenant sees it (P3.9): agents, tools and domain lists of that tenant only. A registry that
    /// holds one tenant returns itself. Without it, lookups see the <see cref="Tenancy.Default"/> tenant.
    /// </summary>
    IRegistry ForTenant(string tenant) => this;

    ValueTask<AgentDescriptor?> GetAgentAsync(string agentId, CancellationToken ct = default);
    ValueTask<ToolDescriptor?> GetToolAsync(string toolId, CancellationToken ct = default);
    ValueTask<IReadOnlyList<AgentDescriptor>> ListAgentsAsync(CancellationToken ct = default);
    ValueTask<IReadOnlyList<ToolDescriptor>> ListToolsAsync(CancellationToken ct = default);

    /// <summary>A shared domain list (P3.2), e.g. <c>internal</c>; null when there is none by that name.</summary>
    ValueTask<DomainList?> GetDomainListAsync(string name, CancellationToken ct = default) => ValueTask.FromResult<DomainList?>(null);
}

/// <summary>
/// A named list of domains shared by tools (P3.2), in <c>policies/manifests/domains.json</c>: which recipients and
/// URLs count as internal, for the egress and PII guardrails. Changed only by GitOps apply (the pull request is the review).
/// </summary>
public sealed record DomainList
{
    public required string Name { get; init; }
    public string Description { get; init; } = "";

    /// <summary>Domains; each also covers its subdomains (<c>contoso.com</c> covers <c>mail.contoso.com</c>).</summary>
    public string[] Domains { get; init; } = [];

    /// <summary>
    /// The tenant it belongs to (P3.9), set only in the registry snapshot; manifests never carry it: the tenant comes
    /// from whoever applies them.
    /// </summary>
    public string? Tenant { get; init; }

    /// <summary>Whether the host (or the domain of an email address) is on the list.</summary>
    public bool Contains(string hostOrAddress)
    {
        var host = DomainNames.Normalize(hostOrAddress);
        return host is not null && Domains.Any(d => DomainNames.Normalize(d) is { } domain && (host == domain || host.EndsWith("." + domain, StringComparison.Ordinal)));
    }
}

public static partial class DomainNames
{
    /// <summary>
    /// The recipients in a value such as <c>Ann Lee &lt;ann@x.com&gt;, bob@y.com</c>, as spans. Entries are separated by
    /// commas or semicolons; in an entry with angle brackets only the bracketed address counts, otherwise every
    /// space-separated word does (so nothing can hide behind a display name).
    /// </summary>
    public static IEnumerable<(int Start, int Length)> Recipients(string text)
    {
        foreach (System.Text.RegularExpressions.Match entry in Entry().Matches(text))
        {
            var brackets = Bracketed().Matches(entry.Value);
            var parts = brackets.Count > 0 ? brackets : Word().Matches(entry.Value);
            foreach (System.Text.RegularExpressions.Match p in parts)
                if (p.Length > 0) yield return (entry.Index + p.Index, p.Length);
        }
    }

    [System.Text.RegularExpressions.GeneratedRegex(@"[^,;]+")]
    private static partial System.Text.RegularExpressions.Regex Entry();

    [System.Text.RegularExpressions.GeneratedRegex(@"(?<=<)[^<>\s]*(?=>)")]
    private static partial System.Text.RegularExpressions.Regex Bracketed();

    [System.Text.RegularExpressions.GeneratedRegex(@"\S+")]
    private static partial System.Text.RegularExpressions.Regex Word();

    private static readonly System.Globalization.IdnMapping Idn = new();

    /// <summary>
    /// The lower-case ASCII (punycode) host of a domain, email address or URL; null when it isn't one. Trailing dots go,
    /// so <c>contoso.com.</c> and <c>CONTOSO.com</c> compare equal, and look-alike Unicode hosts don't pass as ASCII ones.
    /// </summary>
    public static string? Normalize(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var v = value.Trim();
        if (v.Contains("://", StringComparison.Ordinal))
            v = Uri.TryCreate(v, UriKind.Absolute, out var uri) && !string.IsNullOrEmpty(uri.Host) ? uri.Host : "";
        else if (v.LastIndexOf('@') is var at and >= 0) v = v[(at + 1)..];
        v = v.Trim().TrimEnd('.').Trim('[', ']');
        if (v.Length is 0 or > 253 || v.Any(c => char.IsWhiteSpace(c) || c is '/' or '@' or ':' or '<' or '>')) return null;
        try { return Idn.GetAscii(v).ToLowerInvariant(); }
        catch (ArgumentException) { return null; }
    }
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
public sealed record RegistrySnapshot(string Revision, IReadOnlyList<AgentDescriptor> Agents, IReadOnlyList<ToolDescriptor> Tools,
    IReadOnlyList<DomainList>? DomainLists = null);
