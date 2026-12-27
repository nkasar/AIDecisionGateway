using System.Text.Json;
using System.Text.RegularExpressions;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Decision.Engine;

/// <summary>
/// RAG filtering (P3.8): which object types and relations an agent may filter on, and how many objects at once. Only
/// listed types can be asked about, so an agent can't probe the store's other relations (grants, consents).
/// </summary>
public sealed class FilterOptions
{
    public const string Section = "Gateway:Filter";

    public int MaxObjects { get; set; } = 500;

    /// <summary>FGA object type to the relations that may be filtered on. Configuration adds to these.</summary>
    public Dictionary<string, string[]> Relations { get; set; } = new(StringComparer.Ordinal)
    {
        ["kb_article"] = ["can_read"]
    };
}

/// <summary>What an agent asks: keep the <see cref="Objects"/> (<c>kb_article:KB-101</c>) it may see through <see cref="Relation"/>.</summary>
public sealed record FilterRequest
{
    public string? Relation { get; init; }
    public IReadOnlyList<string>? Objects { get; init; }
    /// <summary>The tool the objects are for (<c>kb.search</c>), recorded in the audit; <c>gateway.filter</c> when not given.</summary>
    public string? Tool { get; init; }
    public string? RunId { get; init; }
}

/// <summary>
/// The objects kept, in the order asked, and how many were removed. <see cref="Decision"/> is Deny, with nothing kept,
/// when the agent may not ask at all (kill switch, agent not approved, token revoked).
/// </summary>
public sealed record FilterResponse(string DecisionId, DecisionOutcome Decision, IReadOnlyList<string> Allowed, int Removed, IReadOnlyList<Reason> Reasons);

public sealed record FilterOutcome(int Status, FilterResponse? Response = null, string? Error = null, string? Message = null);

/// <summary>
/// RAG filtering (P3.8): given up to 500 objects, such as document ids from a vector search, keeps those the user
/// <em>and</em> every agent in the chain may see. One OpenFGA batch of checks (the user's groups come from the token, as
/// for tool calls), one audit record (kind <c>filter</c>). Fails closed: if any check errors, nothing is kept.
/// </summary>
public sealed partial class ObjectFilter(IRegistry registry, IKillSwitch killSwitch, IFgaAuthorizer fga, IAuditSink audit,
    IOptions<FilterOptions> options, TimeProvider clock, ITokenRevocations? revocations = null, ILogger<ObjectFilter>? logger = null,
    DecisionMetrics? metrics = null)
{
    private const int ListedInReason = 20;

    public async Task<FilterOutcome> FilterAsync(GatewayPrincipal p, FilterRequest request, string? pep, CancellationToken ct)
    {
        var o = options.Value;
        if (p.PrimaryAgent is null)
            return new(403, Error: "agent_required", Message: "Only an agent can filter objects; a plain user token is not accepted.");
        if (request.Relation is not { Length: > 0 } relation || !NamePattern().IsMatch(relation))
            return new(400, Error: "invalid_relation", Message: "relation is required: a relation name such as can_read.");
        if (request.Objects is not { Count: > 0 } objects || objects.Count > o.MaxObjects)
            return new(400, Error: "invalid_objects", Message: $"objects must hold 1 to {o.MaxObjects} ids.");
        if (request.Tool is { } t && !ToolPattern().IsMatch(t))
            return new(400, Error: "invalid_tool", Message: "tool must be a tool id such as kb.search.");
        if (request.RunId is { } r && !RunPattern().IsMatch(r))
            return new(400, Error: "invalid_run", Message: "Run ids are 1-128 characters: letters, digits, '-', '_', '.', ':'.");
        foreach (var obj in objects)
        {
            var m = ObjectPattern().Match(obj ?? "");
            if (!m.Success)
                return new(400, Error: "invalid_objects", Message: $"'{obj}' is not an object id of the form type:id.");
            if (!o.Relations.TryGetValue(m.Groups["type"].Value, out var allowed) || !allowed.Contains(relation, StringComparer.Ordinal))
                return new(400, Error: "relation_not_filterable",
                    Message: $"Objects of type {m.Groups["type"].Value} can't be filtered on {relation}. Filterable: {string.Join(", ", o.Relations.Select(x => $"{x.Key} ({string.Join(", ", x.Value)})"))}.");
        }

        var started = clock.GetTimestamp();
        var distinct = objects.Distinct(StringComparer.Ordinal).ToList();
        var tool = request.Tool ?? AuditKinds.FilterTool;

        if (await RefusedAsync(p, tool, ct) is { } refusal)
            return new(200, await RecordAsync(p, request, relation, distinct, [], DecisionOutcome.Deny, [refusal], pep, started, ct));

        // Every agent in the chain, and the user when the agent acts for one (attenuation: never more than the weakest link).
        var chain = p.Chain;
        IReadOnlyList<FgaTuple>? membership = p.IsDelegated && p.Groups is { Count: > 0 } groups
            ? groups.Select(g => new FgaTuple(p.Subject, "member", $"group:{g}")).ToList()
            : null;
        var checks = new List<FgaCheck>(distinct.Count * (chain.Count + 1) + chain.Count);
        checks.AddRange(Delegation.Checks(chain));   // P3.5: who may ask whom, in the same batch
        foreach (var obj in distinct)
        {
            foreach (var actor in chain) checks.Add(new FgaCheck(actor, relation, obj));
            if (p.IsDelegated) checks.Add(new FgaCheck(p.Subject, relation, obj, ContextualTuples: membership));
        }

        var results = await fga.ForTenant(p.TenantId).CheckAsync(checks, FgaConsistency.MinimizeLatency, ct);
        if (results.FirstOrDefault(x => x.Error is not null) is { } failed)
        {
            (logger ?? NullLogger<ObjectFilter>.Instance).LogError("Filter checks failed ({Error}); keeping nothing", failed.Error);
            await RecordAsync(p, request, relation, distinct, [], DecisionOutcome.Deny,
                [new Reason("FGA.UNAVAILABLE", $"Authorization check failed ({failed.Error}); failing closed.")], pep, started, ct);
            return new(503, Error: "filter_unavailable", Message: "Permissions can't be checked right now; nothing was kept.");
        }

        if (results.FirstOrDefault(x => !x.Allowed && Delegation.IsDelegationCheck(x.Check)) is { } hop)
            return new(200, await RecordAsync(p, request, relation, distinct, [], DecisionOutcome.Deny, [Delegation.NotAllowed(hop.Check)], pep, started, ct));

        var denied = results.Where(x => !x.Allowed && !Delegation.IsDelegationCheck(x.Check)).Select(x => x.Check.Object).ToHashSet(StringComparer.Ordinal);
        var kept = objects.Where(x => !denied.Contains(x)).ToList();   // the caller's order (and duplicates)
        var removed = distinct.Where(denied.Contains).ToList();
        var reason = new Reason("FILTER.APPLIED", removed.Count == 0
            ? $"Kept all {distinct.Count} objects: {Who(p)} may {relation} each."
            : $"Kept {distinct.Count - removed.Count} of {distinct.Count} objects; removed what {Who(p)} may not {relation}: "
              + string.Join(", ", removed.Take(ListedInReason)) + (removed.Count > ListedInReason ? $" and {removed.Count - ListedInReason} more" : "") + ".");
        return new(200, await RecordAsync(p, request, relation, distinct, kept, DecisionOutcome.Permit, [reason], pep, started, ct, removed.Count));
    }

    private static string Who(GatewayPrincipal p)
    {
        var chain = p.Chain;
        return p.IsDelegated ? $"{p.Subject} or {string.Join(" or ", chain)}" : string.Join(" or ", chain);
    }

    /// <summary>Why the agent may not filter at all, as for a tool call: chain approved, not stopped, token not revoked.</summary>
    private async Task<Reason?> RefusedAsync(GatewayPrincipal p, string tool, CancellationToken ct)
    {
        var tenantRegistry = registry.ForTenant(p.TenantId);   // P3.9
        var chain = new List<AgentDescriptor>();
        foreach (var actor in p.Chain)
        {
            var a = await tenantRegistry.GetAgentAsync(GatewayPrincipal.IdOf(actor), ct);
            if (a is null) return new Reason("PRINCIPAL.UNKNOWN_AGENT", $"{actor} is not registered.");
            if (a.Status != LifecycleStatus.Approved) return new Reason("PRINCIPAL.AGENT_NOT_APPROVED", $"{actor} is {a.Status}.");
            chain.Add(a);
        }
        if (Delegation.Invalid(chain) is { } deep) return deep;   // P3.5
        var agent = (await tenantRegistry.GetAgentAsync(GatewayPrincipal.IdOf(p.PrimaryAgent!), ct))!;
        try
        {
            if (await KillSwitchStage.FindAsync(killSwitch, p, tool, ct) is { } ks)
                return new Reason($"KILLSWITCH.{ks.Scope.ToString().ToUpperInvariant()}", $"Kill switch active for {ks.Scope} '{ks.Target}': {ks.Reason}");
        }
        catch (KillSwitchUnavailableException) { return new Reason("KILLSWITCH.UNAVAILABLE", "Kill switches can't be checked right now; failing closed."); }
        if (agent.Autonomy == AgentAutonomy.Delegated && !p.IsDelegated)
            return new Reason("PRINCIPAL.DELEGATION_REQUIRED", $"{agent.Id} is a delegated agent and must act on behalf of a user.");
        if (p.DpopThumbprint is null && Dpop.RequiredFor(agent))
            return new Reason("DPOP.REQUIRED", $"{agent.Id} must use a DPoP-bound token (RFC 9449); this one is not bound to a key.");
        try
        {
            if (await PrincipalStage.RevokedAsync(revocations, p, ct) is { } revoked)
                return new Reason("CONSENT.TOKEN_REVOKED", $"{p.Subject} revoked {revoked}'s access; tokens issued before the revocation are refused.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Unlike a low-tier tool call, a filter decides what data the model sees: fail closed.
            return new Reason("CONSENT.REVOCATIONS_UNAVAILABLE", "Revoked tokens can't be checked right now; failing closed.");
        }
        return null;
    }

    private async Task<FilterResponse> RecordAsync(GatewayPrincipal p, FilterRequest request, string relation, IReadOnlyList<string> asked,
        IReadOnlyList<string> kept, DecisionOutcome decision, IReadOnlyList<Reason> reasons, string? pep, long started, CancellationToken ct,
        int removed = -1)
    {
        metrics?.Failed(reasons);
        var id = "flt_" + Guid.CreateVersion7().ToString("N");
        var type = asked.Select(x => x[..x.IndexOf(':')]).Distinct().ToList();
        await audit.AppendAsync(new AuditRecord
        {
            DecisionId = id,
            Kind = AuditKinds.Filter,
            Timestamp = clock.GetUtcNow(),
            Tenant = p.TenantId,
            Subject = p.Subject,
            Actors = p.Actors,
            Tool = request.Tool ?? AuditKinds.FilterTool,
            Resource = $"{relation} on {asked.Count} {string.Join("/", type)}".Trim(),
            ArgumentsHash = CanonicalJson.Hash(new Dictionary<string, JsonElement>
            {
                ["relation"] = JsonSerializer.SerializeToElement(relation),
                ["objects"] = JsonSerializer.SerializeToElement(asked)
            }),
            Decision = decision,
            Reasons = reasons,
            DurationMs = clock.GetElapsedTime(started).TotalMilliseconds,
            TraceId = System.Diagnostics.Activity.Current?.TraceId.ToString(),
            TaskId = p.TaskId,
            RunId = request.RunId,
            EnforcementPoint = pep
        }, ct);
        return new FilterResponse(id, decision, kept, removed < 0 ? asked.Count - kept.Count : removed, reasons);
    }

    [GeneratedRegex(@"^[a-z_][a-z0-9_]{0,63}$")]
    private static partial Regex NamePattern();

    [GeneratedRegex(@"^(?<type>[a-z_][a-z0-9_]{0,63}):[^\s#:*][^\s#]{0,255}$")]
    private static partial Regex ObjectPattern();

    [GeneratedRegex(@"^[A-Za-z0-9_.\-]{1,128}$")]
    private static partial Regex ToolPattern();

    [GeneratedRegex(@"^[A-Za-z0-9\-_.:]{1,128}$")]
    private static partial Regex RunPattern();
}
