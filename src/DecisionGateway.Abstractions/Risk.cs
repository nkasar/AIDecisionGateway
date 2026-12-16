namespace DecisionGateway.Abstractions;

/// <summary>One reason a call looks riskier than usual (P3.6), and what it added to the score.</summary>
public sealed record RiskSignal(string Code, int Points, string Detail);

/// <summary>
/// A call's risk score (0-100) and the signals behind it. Cedar sees it as <c>context.risk</c>; the audit keeps it.
/// <see cref="Amount"/> is the call's amount argument, kept so the baselines can learn what is usual.
/// </summary>
public sealed record RiskTrace(int Score, IReadOnlyList<RiskSignal> Signals, bool BaselineReady,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)] decimal? Amount = null);

public static class RiskCodes
{
    public const string NewTool = "new_tool";
    public const string OffHours = "off_hours";
    public const string Burst = "burst";
    public const string RecentErrors = "recent_errors";
    public const string TaintedRun = "tainted_run";
    public const string HighAmount = "high_amount";

    /// <summary>The deny code while an agent's calls for one user (or for itself) are paused after an error storm.</summary>
    public const string ErrorStorm = "RISK.ERROR_STORM";
}

/// <summary>How an agent's permitted amounts on one tool are spread, from the audit.</summary>
public sealed record AmountStats(long Count, decimal Median, decimal P95, decimal Max);

/// <summary>
/// What is usual for one agent (P3.6): its permitted calls over the baseline window (14 days by default), from the
/// audit. Hours are UTC. <see cref="PeakPerMinute"/> is the 95th percentile of calls per minute over the minutes it
/// was active.
/// </summary>
public sealed record AgentBaseline
{
    public required string Agent { get; init; }

    /// <summary>The agent's tenant (P3.9): two tenants' agents of the same name have their own baselines.</summary>
    public string Tenant { get; init; } = Tenancy.Default;
    public required DateTimeOffset From { get; init; }
    public required DateTimeOffset To { get; init; }
    public long Calls { get; init; }
    public int ActiveDays { get; init; }
    public IReadOnlyDictionary<string, long> Tools { get; init; } = new Dictionary<string, long>();
    public long[] Hours { get; init; } = new long[24];
    public double PeakPerMinute { get; init; }
    public IReadOnlyDictionary<string, AmountStats> Amounts { get; init; } = new Dictionary<string, AmountStats>();
}

/// <summary>Aggregates over the decision audit that a plain search can't do cheaply.</summary>
public interface IAuditStatistics
{
    /// <summary>One baseline per agent with permitted calls in [<paramref name="from"/>, <paramref name="to"/>).</summary>
    Task<IReadOnlyList<AgentBaseline>> BaselinesAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken ct = default);
}

/// <summary>The decision audit in the order it was written, for export (P3.6, SIEM).</summary>
public interface IAuditFeed
{
    /// <summary>Up to <paramref name="limit"/> records with a sequence above <paramref name="after"/>, oldest first.</summary>
    Task<IReadOnlyList<AuditRecord>> AfterAsync(long after, int limit, CancellationToken ct = default);
}

/// <summary>An agent's calls for one subject stopped for a while after an error storm.</summary>
public sealed record RiskPause(string Agent, string Subject, string Reason, DateTimeOffset Since, DateTimeOffset Until);

public sealed record RiskSnapshot(long CallsLastMinute, long Errors, RiskPause? Pause);

/// <summary>
/// Short-lived counters behind the live risk signals and error storms (P3.6): Redis when replicas share them, or
/// process memory. Counts are per minute and approximate; they never decide alone, they feed the score.
/// </summary>
public interface IRiskCounters
{
    /// <summary>One tenant's counters and pauses (P3.9). Without it, the default tenant's.</summary>
    IRiskCounters ForTenant(string tenant) => this;

    /// <summary>
    /// What is known right now about the agent, for the subject, in one read: calls in the last minute, refusals and
    /// failures in <paramref name="errorWindow"/>, and a pause if there is one.
    /// </summary>
    ValueTask<RiskSnapshot> SnapshotAsync(string agent, string subject, DateTimeOffset now, TimeSpan errorWindow, CancellationToken ct = default);

    /// <summary>Counts one decision for the agent. Best effort: it doesn't wait for the store.</summary>
    void CountCall(string agent, DateTimeOffset now);

    /// <summary>Counts a refusal or a failed tool call for the agent and subject; returns the count in the window.</summary>
    ValueTask<long> CountErrorAsync(string agent, string subject, DateTimeOffset now, TimeSpan window, CancellationToken ct = default);

    /// <summary>Pauses the agent for the subject; false when it already was (so the owner is told once).</summary>
    ValueTask<bool> PauseAsync(RiskPause pause, CancellationToken ct = default);
    ValueTask<RiskPause?> GetPauseAsync(string agent, string subject, DateTimeOffset now, CancellationToken ct = default);
    ValueTask<IReadOnlyList<RiskPause>> PausesAsync(DateTimeOffset now, CancellationToken ct = default);
    ValueTask<bool> LiftAsync(string agent, string subject, CancellationToken ct = default);

    /// <summary>True the first time a key is seen within <paramref name="ttl"/> (alerts are sent once per window).</summary>
    ValueTask<bool> FirstTimeAsync(string key, TimeSpan ttl, CancellationToken ct = default);
}

/// <summary>Something an agent's owner should hear about.</summary>
public sealed record OwnerAlert(string Owner, string Agent, string Kind, string Subject, string Body);

public interface IOwnerAlerts
{
    /// <summary>Queues the alert; never blocks or fails a decision.</summary>
    void Send(OwnerAlert alert);
}

/// <summary>Per-minute buckets shared by the in-memory and Redis risk counters.</summary>
public static class RiskWindows
{
    public static long Minute(DateTimeOffset t) => t.ToUnixTimeSeconds() / 60;

    public static int Minutes(TimeSpan window) => Math.Max(1, (int)Math.Ceiling(window.TotalMinutes));

    /// <summary>Calls in the sliding minute: the current bucket plus the previous one, weighted by how much of it is still inside.</summary>
    public static long SlidingMinute(long current, long previous, DateTimeOffset now) =>
        current + (long)Math.Round(previous * (1 - now.ToUnixTimeMilliseconds() % 60_000 / 60_000d));
}
