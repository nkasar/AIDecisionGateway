using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace DecisionGateway.Decision.Fga;

/// <summary>Relationship-check metrics (meter <c>DecisionGateway.Fga</c>): cache hit rate and OpenFGA calls.</summary>
public sealed class FgaMetrics
{
    public const string MeterName = "DecisionGateway.Fga";

    private readonly Counter<long> _lookups;
    private readonly Histogram<double> _batch;

    public FgaMetrics(IMeterFactory meters)
    {
        var meter = meters.Create(MeterName);
        _lookups = meter.CreateCounter<long>("gateway.fga.checks", "{check}",
            "Relationship checks by cache result: hit, miss (sent to OpenFGA), or bypass (not cacheable).");
        _batch = meter.CreateHistogram<double>("gateway.fga.batch.duration", "ms",
            "Time for one batch of checks sent to OpenFGA.",
            advice: new InstrumentAdvice<double> { HistogramBucketBoundaries = [0.5, 1, 2, 5, 10, 25, 50, 100, 250] });
    }

    public void Check(string result, long count = 1)
    {
        if (count > 0) _lookups.Add(count, new KeyValuePair<string, object?>("gateway.cache_result", result));
    }

    public void Batch(double ms, bool failed) =>
        _batch.Record(ms, new KeyValuePair<string, object?>("gateway.failed", failed));
}
