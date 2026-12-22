namespace DecisionGateway.Abstractions;

/// <summary>
/// Limits on one tool, from its manifest (<c>limits</c>). Anything left out comes from <see cref="DefaultsFor"/>,
/// which depends on the tool's risk tier. A value of 0 means "no limit" for that dimension.
/// </summary>
public sealed record ToolLimits
{
    /// <summary>Calls per minute for one agent acting for one user (or for itself), sliding window.</summary>
    public int? RatePerMinute { get; init; }

    /// <summary>Permitted calls per UTC day for one user (or autonomous agent).</summary>
    public int? DailyQuota { get; init; }

    /// <summary>Permitted calls per UTC calendar month for one user (or autonomous agent).</summary>
    public int? MonthlyQuota { get; init; }

    /// <summary>What one permitted call costs, in USD; counted against the agent's cost budgets.</summary>
    public decimal? CostUsd { get; init; }

    /// <summary>The same call (agent, user, tool and arguments) more than this many times in the loop window is a loop.</summary>
    public int? LoopMaxRepeats { get; init; }

    public int? LoopWindowSeconds { get; init; }

    /// <summary>
    /// Tier defaults: riskier tools get lower rates; every tool gets loop detection (the same call more than 20 times a
    /// minute; a tool whose repeats are a real problem, such as email, sets a lower number).
    /// </summary>
    public static ToolLimits DefaultsFor(int riskTier) => new()
    {
        RatePerMinute = riskTier switch { <= 0 => 600, 1 => 300, 2 => 60, _ => 20 },
        LoopMaxRepeats = 20,
        LoopWindowSeconds = 60
    };

    /// <summary>The manifest's limits over the tier defaults.</summary>
    public static ToolLimits Effective(ToolDescriptor tool)
    {
        var d = DefaultsFor(tool.RiskTier);
        var m = tool.Limits;
        if (m is null) return d;
        return new ToolLimits
        {
            RatePerMinute = m.RatePerMinute ?? d.RatePerMinute,
            DailyQuota = m.DailyQuota ?? d.DailyQuota,
            MonthlyQuota = m.MonthlyQuota ?? d.MonthlyQuota,
            CostUsd = m.CostUsd ?? d.CostUsd,
            LoopMaxRepeats = m.LoopMaxRepeats ?? d.LoopMaxRepeats,
            LoopWindowSeconds = m.LoopWindowSeconds ?? d.LoopWindowSeconds
        };
    }
}

/// <summary>Limits on one agent across all its tools, from its manifest (<c>limits</c>). Unset means no limit.</summary>
public sealed record AgentLimits
{
    /// <summary>Calls per minute across all tools and users.</summary>
    public int? RatePerMinute { get; init; }

    /// <summary>Spend per UTC day, from the tools' <see cref="ToolLimits.CostUsd"/>.</summary>
    public decimal? CostPerDayUsd { get; init; }

    /// <summary>Spend in one run (see <see cref="DecisionRequest.RunId"/>).</summary>
    public decimal? CostPerRunUsd { get; init; }

    /// <summary>Permitted calls in one run.</summary>
    public int? MaxCallsPerRun { get; init; }

    /// <summary>Wall-clock minutes from a run's first call; later calls in the run are refused.</summary>
    public int? MaxRunMinutes { get; init; }
}

/// <summary>
/// Limits on one tenant across all its agents (P3.9), from the gateway's settings (<c>Gateway:TenantLimits:{tenant}</c>),
/// on top of each agent's and tool's own. Unset means no limit.
/// </summary>
public sealed record TenantLimits
{
    /// <summary>Calls per minute across the tenant's agents, tools and users.</summary>
    public int? RatePerMinute { get; init; }

    /// <summary>Spend per UTC day across the tenant's agents, from the tools' <see cref="ToolLimits.CostUsd"/>.</summary>
    public decimal? CostPerDayUsd { get; init; }
}

public sealed class TenantLimitOptions
{
    public const string Section = "Gateway:TenantLimits";

    /// <summary>By tenant; <c>*</c> applies to tenants not listed.</summary>
    public Dictionary<string, TenantLimits> Tenants { get; set; } = new(StringComparer.Ordinal);

    public TenantLimits? For(string tenant) => Tenants.GetValueOrDefault(tenant) ?? Tenants.GetValueOrDefault("*");
}

public static class BudgetCodes
{
    public const string Rate = "BUDGET.RATE";
    public const string Quota = "BUDGET.QUOTA";
    public const string Cost = "BUDGET.COST";
    public const string Run = "BUDGET.RUN";
    public const string Loop = "LOOP.REPEATED";
    public const string Unavailable = "BUDGET.UNAVAILABLE";

    public static bool IsBudget(string code) =>
        code.StartsWith("BUDGET.", StringComparison.Ordinal) || code.StartsWith("LOOP.", StringComparison.Ordinal);
}

public enum CounterKind
{
    /// <summary>Adds <see cref="BudgetCounter.Amount"/> to a counter that expires at <see cref="BudgetCounter.ExpiresAt"/>.</summary>
    Window,

    /// <summary>Remembers the first call's time; refused once <see cref="BudgetCounter.Limit"/> milliseconds have passed since.</summary>
    Deadline,

    /// <summary>
    /// Counts the calls in the last <see cref="BudgetCounter.WindowMs"/> exactly: each call charged is one entry in a log
    /// (a Redis sorted set), so the log holds at most <see cref="BudgetCounter.Limit"/> entries. Never refunded.
    /// </summary>
    Sliding
}

/// <summary>One counter a call is checked against and, if every counter has room, charged to.</summary>
public sealed record BudgetCounter(
    string Key,
    string Code,
    long Limit,
    long Amount,
    DateTimeOffset ExpiresAt,
    bool Refundable,
    CounterKind Kind = CounterKind.Window,
    long WindowMs = 0,
    string? Label = null)
{
    /// <summary>When a refused call could succeed again; null when waiting won't help (a run that is over).</summary>
    public DateTimeOffset? RetryAt { get; init; }

    /// <summary>The agent whose limit this is, when it isn't the one calling: another in its chain (P3.5).</summary>
    public string? Agent { get; init; }
}

/// <param name="Exceeded">The first counter without room; nothing was charged.</param>
/// <param name="Used">Each counter's value after charging (Deadline counters: elapsed milliseconds).</param>
/// <param name="RetryAt">For a refused Sliding counter: when its oldest call leaves the window.</param>
public sealed record BudgetResult(BudgetCounter? Exceeded, IReadOnlyList<long> Used, DateTimeOffset? RetryAt = null)
{
    public bool Allowed => Exceeded is null;
}

/// <summary>Atomic, all-or-nothing check-and-charge of a call's counters (Redis Lua, or in memory for tests).</summary>
public interface IBudgetStore
{
    ValueTask<BudgetResult> TryConsumeAsync(IReadOnlyList<BudgetCounter> counters, DateTimeOffset now, CancellationToken ct = default);

    /// <summary>Gives back the refundable counters of a call that was charged but in the end not permitted.</summary>
    ValueTask ReleaseAsync(IReadOnlyList<BudgetCounter> counters, CancellationToken ct = default);
}

/// <summary>One call in a running total (<see cref="ArgumentRule.MaxTotal"/>).</summary>
/// <param name="Units">The argument's value in millionths.</param>
public sealed record TotalEntry(string Key, string Id, long Units, TimeSpan Window);

/// <summary>Running totals over a sliding window (Redis, or in memory for tests and single-node runs).</summary>
public interface ITotalStore
{
    /// <summary>Adds the call and returns the total of its window, itself included, in one atomic step.</summary>
    ValueTask<long> AddAsync(TotalEntry entry, DateTimeOffset now, CancellationToken ct = default);

    /// <summary>Takes out a call that in the end was not permitted.</summary>
    ValueTask RemoveAsync(TotalEntry entry, CancellationToken ct = default);
}
