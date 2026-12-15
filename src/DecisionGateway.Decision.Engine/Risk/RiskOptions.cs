namespace DecisionGateway.Decision.Engine.Risk;

/// <summary><c>Gateway:Risk</c>: risk scoring v1 (heuristics), baselines and error storms (P3.6).</summary>
public sealed class RiskOptions
{
    public const string Section = "Gateway:Risk";

    /// <summary>Off: no score, no <c>context.risk</c>, no pauses.</summary>
    public bool Enabled { get; set; } = true;

    // ---- Baselines ----

    /// <summary>How far back a baseline looks (rolling).</summary>
    public int BaselineDays { get; set; } = 14;

    /// <summary>How often the baselines are recomputed from the audit.</summary>
    public TimeSpan BaselineRefresh { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>
    /// A baseline counts only with this many permitted calls on this many different days; until then the signals that
    /// compare with it (new tool, off hours, high amount, burst against the usual rate) stay quiet.
    /// </summary>
    public long MinBaselineCalls { get; set; } = 50;
    public int MinBaselineDays { get; set; } = 3;

    // ---- Signals and their points (the score is their sum, at most 100) ----

    public int NewToolPoints { get; set; } = 25;
    public int OffHoursPoints { get; set; } = 15;
    public int BurstPoints { get; set; } = 20;
    public int RecentErrorsPoints { get; set; } = 20;
    public int TaintedRunPoints { get; set; } = 30;
    public int HighAmountPoints { get; set; } = 30;

    /// <summary>An hour with less than this share of the agent's usual calls is "off hours" for it.</summary>
    public double OffHoursShare { get; set; } = 0.02;

    /// <summary>A burst: more calls in the last minute than this many times the agent's usual peak minute...</summary>
    public double BurstFactor { get; set; } = 3;

    /// <summary>...and at least this many (a quiet agent's 3 calls a minute is no burst).</summary>
    public int BurstMinimum { get; set; } = 30;

    /// <summary>Without a baseline, a burst is more than this many calls a minute.</summary>
    public int BurstWithoutBaseline { get; set; } = 600;

    /// <summary>Numeric arguments read as the call's amount (heuristics v1: by name).</summary>
    public string[] AmountArguments { get; set; } = ["amount"];

    /// <summary>A high amount: more than this many times the agent's median on that tool...</summary>
    public decimal AmountFactor { get; set; } = 3;

    /// <summary>...once the baseline has this many amounts for the tool.</summary>
    public long MinAmountSamples { get; set; } = 10;

    /// <summary>Refusals and failed tool calls in <see cref="ErrorWindow"/> that make the "recent errors" signal.</summary>
    public int RecentErrors { get; set; } = 5;

    public TimeSpan ErrorWindow { get; set; } = TimeSpan.FromMinutes(5);

    // ---- Error storms (carried over from P2.4) ----

    /// <summary>This many refusals and failed tool calls in <see cref="ErrorWindow"/> pause the agent for that user (0: never).</summary>
    public int StormThreshold { get; set; } = 50;

    /// <summary>How long a pause lasts unless an operator lifts it earlier.</summary>
    public TimeSpan PauseFor { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>Agents never paused (e.g. a load-test agent whose refusals are the point).</summary>
    public string[] StormExempt { get; set; } = [];
}
