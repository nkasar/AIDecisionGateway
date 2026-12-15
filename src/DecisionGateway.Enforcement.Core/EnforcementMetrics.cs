using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace DecisionGateway.Enforcement.Core;

/// <summary>
/// Enforcement-point telemetry (meter and activity source <c>DecisionGateway.Enforcement</c>). The duration is
/// what the gateway adds before a call is forwarded (decision, obligations, tool token): the Phase 1 latency
/// budget (p99 under 25 ms, warm cache) is measured on this histogram.
/// </summary>
public sealed class EnforcementMetrics
{
    public const string Name = "DecisionGateway.Enforcement";
    public static readonly ActivitySource ActivitySource = new(Name);

    private readonly Counter<long> _calls;
    private readonly Histogram<double> _overhead;

    public EnforcementMetrics(IMeterFactory meters)
    {
        var meter = meters.Create(Name);
        _calls = meter.CreateCounter<long>("gateway.enforcement.calls", "{call}",
            "Tool calls seen by an enforcement point, by result: forwarded, or the refusal code.");
        _overhead = meter.CreateHistogram<double>("gateway.enforcement.overhead", "ms",
            "Time the enforcement point spent before forwarding or refusing (decision, obligations, tool token).",
            // Fine below 30 ms, so a p99 near the 25 ms target can be read from the buckets (P3.7).
            advice: new InstrumentAdvice<double> { HistogramBucketBoundaries = [0.5, 1, 2, 3, 4, 5, 6, 8, 10, 12, 15, 20, 25, 30, 40, 50, 75, 100, 150, 250, 500] });
    }

    /// <param name="pep">Which enforcement point: <c>http</c> or <c>mcp</c>.</param>
    /// <param name="tool">Registered tool id, or <c>unknown</c>.</param>
    /// <param name="result"><c>forwarded</c>, or the refusal error code (e.g. <c>access_denied</c>).</param>
    public void Record(string pep, string tool, string result, TimeSpan overhead)
    {
        var tags = new TagList { { "gateway.pep", pep }, { "gateway.tool", tool }, { "gateway.result", result } };
        _calls.Add(1, tags);
        _overhead.Record(overhead.TotalMilliseconds, tags);
    }
}
