using System.Text.Json.Serialization;

namespace DecisionGateway.Abstractions;

// ---------------- Fine-grained authorization ----------------

public enum FgaConsistency { MinimizeLatency, HigherConsistency }

/// <summary>A relationship tuple, e.g. <c>user:alice member group:finance</c>.</summary>
public sealed record FgaTuple(string User, string Relation, string Object)
{
    public override string ToString() => $"{User} {Relation} {Object}";
}

/// <param name="Cacheable">May the result be served from cache (low-risk, no time-dependent context).</param>
/// <param name="ContextualTuples">Facts true for this check only and never stored, e.g. group memberships from the user's token.</param>
public sealed record FgaCheck(
    string User,
    string Relation,
    string Object,
    IReadOnlyDictionary<string, object>? Context = null,
    bool Cacheable = false,
    IReadOnlyList<FgaTuple>? ContextualTuples = null)
{
    public override string ToString() => $"{User} {Relation} {Object}";
}

public sealed record FgaCheckResult(FgaCheck Check, bool Allowed, string? Error = null, bool FromCache = false);

public interface IFgaAuthorizer
{
    /// <summary>
    /// Checks against one tenant's OpenFGA store (P3.9, ADR 0014: a store per tenant). An authorizer with one store
    /// returns itself; without it, checks go to the <see cref="Tenancy.Default"/> tenant's store.
    /// </summary>
    IFgaAuthorizer ForTenant(string tenant) => this;

    Task<IReadOnlyList<FgaCheckResult>> CheckAsync(
        IReadOnlyList<FgaCheck> checks, FgaConsistency consistency, CancellationToken ct = default);
}

// ---------------- Kill switch ----------------

[JsonConverter(typeof(JsonStringEnumConverter<KillSwitchScope>))]
public enum KillSwitchScope { Global, Tenant, Agent, Tool }

/// <param name="Tenant">
/// For an agent or tool switch, the tenant whose agent or tool it stops (P3.9): another tenant's agent of the same name
/// carries on. Null in switches from before P3.9: the default tenant.
/// </param>
public sealed record KillSwitchEntry(KillSwitchScope Scope, string Target, string Reason, string ActivatedBy, DateTimeOffset ActivatedAt,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Tenant = null)
{
    /// <summary>The tenant the switch stops: its target for a tenant switch, everyone (<c>*</c>) for a global one.</summary>
    [JsonIgnore]
    public string Stops => Scope switch { KillSwitchScope.Global => "*", KillSwitchScope.Tenant => Target, _ => Tenant ?? Tenancy.Default };
}

/// <summary>The engaged switches aren't known (yet), so nothing can be said to be allowed.</summary>
public sealed class KillSwitchUnavailableException(string message = "Kill switches can't be read yet.", Exception? inner = null) : Exception(message, inner);

public interface IKillSwitch
{
    /// <summary>
    /// Returns the first active switch that matches, or null. Throws <see cref="KillSwitchUnavailableException"/> when the
    /// switches aren't known: refuse the call.
    /// </summary>
    ValueTask<KillSwitchEntry?> FindActiveAsync(string tenant, string? agent, string tool, CancellationToken ct = default);
    ValueTask ActivateAsync(KillSwitchEntry entry, CancellationToken ct = default);
    /// <summary>Releases a switch; <paramref name="tenant"/> names whose agent or tool switch (ignored for global and tenant switches).</summary>
    ValueTask<bool> DeactivateAsync(KillSwitchScope scope, string target, string tenant, CancellationToken ct = default);
    ValueTask<bool> DeactivateAsync(KillSwitchScope scope, string target, CancellationToken ct = default) =>
        DeactivateAsync(scope, target, Tenancy.Default, ct);
    ValueTask<IReadOnlyList<KillSwitchEntry>> ListAsync(CancellationToken ct = default);
}

// ---------------- Audit ----------------

public sealed record AuditRecord
{
    /// <summary>Position in the whole audit (every tenant), for paging and the feed.</summary>
    public long Sequence { get; init; }

    /// <summary>
    /// Position in its tenant's hash chain (P3.9: one chain per tenant, ADR 0014); <see cref="PrevHash"/> is the hash of
    /// the tenant's record before it. Null for records sealed before P3.9, which form one chain across tenants. Left out
    /// of the JSON when null, so their hashes are unchanged.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? TenantSequence { get; init; }

    /// <summary>The chain a record belongs to: its tenant's, or "" for the shared chain of records from before P3.9.</summary>
    public static string ChainOf(AuditRecord r) => r.TenantSequence is null ? "" : r.Tenant;
    public required string DecisionId { get; init; }
    public required DateTimeOffset Timestamp { get; init; }
    public required string Tenant { get; init; }
    public required string Subject { get; init; }
    public IReadOnlyList<string> Actors { get; init; } = [];
    public required string Tool { get; init; }
    public string? Resource { get; init; }
    public required string ArgumentsHash { get; init; }
    public required DecisionOutcome Decision { get; init; }
    public IReadOnlyList<Reason> Reasons { get; init; } = [];
    public IReadOnlyList<Obligation> Obligations { get; init; } = [];
    public IReadOnlyList<StageTrace> Stages { get; init; } = [];
    public double DurationMs { get; init; }
    public string? TraceId { get; init; }
    public string? TaskId { get; init; }

    // Added in Phase 1. Omitted when null so records written before them still hash the same.
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public DecisionOutcome? ShadowDecision { get; init; }

    /// <summary>Enforcement point that asked on the agent's behalf (e.g. <c>pep:gateway-proxy</c>); null when the agent asked directly.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? EnforcementPoint { get; init; }

    /// <summary>The approval or confirmation this decision opened, or whose grant it used (P2.5: links the two).</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? ApprovalId { get; init; }

    /// <summary>
    /// Null for a decision. <see cref="AuditKinds.Admin"/> for an operator action, such as engaging a kill switch: the same
    /// hash chain records it, with <see cref="Subject"/> the operator, <see cref="Tool"/> the action's area and
    /// <see cref="Resource"/> its target.
    /// </summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? Kind { get; init; }

    /// <summary>What the Policy stage was asked and answered (P2.7), so a new policy bundle can be replayed against it.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public PolicyTrace? Policy { get; init; }

    /// <summary>Each guardrail provider's verdict (P3.1), with its version. Null when the tool has none.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<GuardrailTrace>? Guardrails { get; init; }

    /// <summary>The agent run the call said it belongs to (P3.4: where the output check records taint).</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? RunId { get; init; }

    /// <summary>For an <see cref="AuditKinds.Output"/> record: the decision whose tool result was checked.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? OutputOf { get; init; }

    /// <summary>The call's risk score and signals (P3.6). Null for records written before it, or with scoring off.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public RiskTrace? Risk { get; init; }

    public string PrevHash { get; init; } = "";
    public string Hash { get; init; } = "";
}

public sealed record AuditVerification(bool Valid, long RecordsChecked, long? FirstBrokenSequence, string? Message);

public static class AuditKinds
{
    public const string Admin = "admin";

    /// <summary>A tool result checked before the agent saw it (P3.4); <see cref="AuditRecord.OutputOf"/> names the decision.</summary>
    public const string Output = "output";

    /// <summary>An agent reported content it read outside the gateway, tainting its run (P3.3).</summary>
    public const string Run = "run";

    /// <summary>Objects filtered for an agent (P3.8, RAG): which of them the user and every agent in the chain may see.</summary>
    public const string Filter = "filter";

    /// <summary>One agent asking another to act for it, through the A2A proxy (P3.5); the resource names the agent asked.</summary>
    public const string Delegation = "delegation";
    /// <summary>The <see cref="AuditRecord.Tool"/> of kill-switch actions.</summary>
    public const string KillSwitchTool = "gateway.killswitch", PolicyTool = "gateway.policy", ConsentTool = "gateway.consent", RunTool = "gateway.run",
        RiskTool = "gateway.risk", FilterTool = "gateway.filter", DelegationTool = "gateway.a2a";

    /// <summary>The agent a record is about: the current actor, or the subject of an autonomous agent's call.</summary>
    public static string? AgentOf(AuditRecord r) =>
        r.Actors.Count > 0 ? r.Actors[0] : r.Subject.StartsWith("agent:", StringComparison.Ordinal) ? r.Subject : null;
}

/// <summary>
/// Audit search (P2.5). Every filter is optional and exact; <see cref="Before"/> pages backwards by sequence, newest first.
/// <see cref="Agent"/> and <see cref="Subject"/> take a bare id (<c>alice</c>) or a prefixed one (<c>user:alice</c>).
/// </summary>
public sealed record AuditQuery
{
    public const int MaxLimit = 200;

    /// <summary>Only these tenants' records (P3.9: an admin reads their own tenant's audit); null: every tenant.</summary>
    public IReadOnlyCollection<string>? Tenants { get; init; }
    public string? Agent { get; init; }
    public string? Subject { get; init; }
    public string? Tool { get; init; }
    public DecisionOutcome? Outcome { get; init; }
    public string? ApprovalId { get; init; }
    public DateTimeOffset? From { get; init; }
    public DateTimeOffset? To { get; init; }
    public long? Before { get; init; }
    public int Limit { get; init; } = 50;

    /// <summary>Prefixes bare ids and bounds the page size.</summary>
    public AuditQuery Normalized() => this with
    {
        Agent = Prefixed(Agent, "agent:"),
        Subject = Prefixed(Subject, "user:"),
        Tool = Blank(Tool), ApprovalId = Blank(ApprovalId),
        Limit = Math.Clamp(Limit, 1, MaxLimit)
    };

    public bool Matches(AuditRecord r) =>
        (Agent is null || AuditKinds.AgentOf(r) == Agent) && (Subject is null || r.Subject == Subject) &&
        (Tool is null || r.Tool == Tool) && (Outcome is null || r.Decision == Outcome) &&
        (ApprovalId is null || r.ApprovalId == ApprovalId) &&
        (From is null || r.Timestamp >= From) && (To is null || r.Timestamp < To) && (Before is null || r.Sequence < Before) &&
        (Tenants is null || Tenants.Contains(r.Tenant));

    private static string? Blank(string? v) => string.IsNullOrWhiteSpace(v) ? null : v.Trim();
    private static string? Prefixed(string? v, string prefix) =>
        Blank(v) is not { } t ? null : t.Contains(':') ? t : prefix + t;
}

/// <summary>A page of records, newest first; <see cref="Next"/> is the <see cref="AuditQuery.Before"/> for the next page.</summary>
public sealed record AuditPage(IReadOnlyList<AuditRecord> Items, long? Next);

/// <summary>
/// One record checked against the chain: its hash matches its content, it points at the record before it, and the
/// record after it (if any) points back at it. Verifying the whole chain is <see cref="IAuditSink.VerifyAsync"/>.
/// </summary>
public sealed record AuditRecordCheck(long Sequence, bool HashValid, bool LinkedToPrevious, bool? LinkedToNext)
{
    public bool Valid => HashValid && LinkedToPrevious && LinkedToNext != false;
}

/// <summary>The store will never take this record (its content can't be stored), so trying again is no use.</summary>
public sealed class AuditRecordRejectedException(string message, Exception inner) : Exception(message, inner);

public interface IAuditSink
{
    /// <summary>
    /// Appends the record to the hash chain; returns it with sequence and hashes filled in. Throws
    /// <see cref="AuditRecordRejectedException"/> for a record it can never store.
    /// </summary>
    ValueTask<AuditRecord> AppendAsync(AuditRecord record, CancellationToken ct = default);
    ValueTask<AuditRecord?> GetAsync(string decisionId, CancellationToken ct = default);
    ValueTask<IReadOnlyList<AuditRecord>> RecentAsync(int limit, CancellationToken ct = default);
    /// <summary>Verifies every chain: each tenant's, and the shared one from before P3.9.</summary>
    ValueTask<AuditVerification> VerifyAsync(CancellationToken ct = default);

    /// <summary>Verifies one tenant's chain (P3.9), from its first record.</summary>
    ValueTask<AuditVerification> VerifyAsync(string tenant, CancellationToken ct = default) => VerifyAsync(ct);
    ValueTask<AuditPage> SearchAsync(AuditQuery query, CancellationToken ct = default);
    /// <summary>Checks one record and its links to its neighbours; null when the decision is not in the audit.</summary>
    ValueTask<AuditRecordCheck?> CheckAsync(string decisionId, CancellationToken ct = default);
}
