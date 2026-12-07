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
    Task<IReadOnlyList<FgaCheckResult>> CheckAsync(
        IReadOnlyList<FgaCheck> checks, FgaConsistency consistency, CancellationToken ct = default);
}

// ---------------- Kill switch ----------------

[JsonConverter(typeof(JsonStringEnumConverter<KillSwitchScope>))]
public enum KillSwitchScope { Global, Tenant, Agent, Tool }

public sealed record KillSwitchEntry(KillSwitchScope Scope, string Target, string Reason, string ActivatedBy, DateTimeOffset ActivatedAt);

public interface IKillSwitch
{
    /// <summary>Returns the first active switch that matches, or null.</summary>
    ValueTask<KillSwitchEntry?> FindActiveAsync(string tenant, string? agent, string tool, CancellationToken ct = default);
    ValueTask ActivateAsync(KillSwitchEntry entry, CancellationToken ct = default);
    ValueTask<bool> DeactivateAsync(KillSwitchScope scope, string target, CancellationToken ct = default);
    ValueTask<IReadOnlyList<KillSwitchEntry>> ListAsync(CancellationToken ct = default);
}

// ---------------- Audit ----------------

public sealed record AuditRecord
{
    public long Sequence { get; init; }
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

    public string PrevHash { get; init; } = "";
    public string Hash { get; init; } = "";
}

public sealed record AuditVerification(bool Valid, long RecordsChecked, long? FirstBrokenSequence, string? Message);

public interface IAuditSink
{
    /// <summary>Appends the record to the hash chain; returns it with sequence and hashes filled in.</summary>
    ValueTask<AuditRecord> AppendAsync(AuditRecord record, CancellationToken ct = default);
    ValueTask<AuditRecord?> GetAsync(string decisionId, CancellationToken ct = default);
    ValueTask<IReadOnlyList<AuditRecord>> RecentAsync(int limit, CancellationToken ct = default);
    ValueTask<AuditVerification> VerifyAsync(CancellationToken ct = default);
}
