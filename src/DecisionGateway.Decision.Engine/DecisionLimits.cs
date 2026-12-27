using System.Diagnostics;

namespace DecisionGateway.Decision.Engine;

public sealed class DecisionLimitOptions
{
    public const string Section = "Gateway:Decision";

    /// <summary>
    /// Longest a decision may take, in seconds, whatever its services do. Under the 10 s the proxies wait for one answer,
    /// so they get a refusal with a reason instead of giving up and asking again.
    /// </summary>
    public double LimitSeconds { get; set; } = 9;
}

/// <summary>
/// One decision's time. The checks (stages, approval, run ledger) share the first two thirds, storing the audit record
/// gets two ninths from when it starts (2 s of 9; it normally takes milliseconds), and what follows the decision (giving back budget, counting errors) the rest. A step
/// that isn't done in time isn't waited for, also when it ignores its token.
/// </summary>
internal sealed class DecisionTime(TimeSpan total, long started, CancellationToken caller) : IDisposable
{
    private const double ChecksShare = 6 / 9.0, AuditShare = 2 / 9.0;
    private readonly List<CancellationTokenSource> _sources = new(2);
    private CancellationToken? _checks, _audit, _after;

    public CancellationToken Checks => _checks ??= Until(ChecksShare);
    public CancellationToken Audit => _audit ??= Until(Math.Min(1, Stopwatch.GetElapsedTime(started) / total + AuditShare));
    public CancellationToken After => _after ??= Until(1);

    /// <summary>The failure came from a service or from this limit, not from a caller that went away.</summary>
    public bool Failed(Exception ex) => ex is not OperationCanceledException || !caller.IsCancellationRequested;

    private CancellationToken Until(double share)
    {
        var source = CancellationTokenSource.CreateLinkedTokenSource(caller);
        var left = total * share - Stopwatch.GetElapsedTime(started);
        source.CancelAfter(left > TimeSpan.Zero ? left : TimeSpan.Zero);
        _sources.Add(source);
        return source.Token;
    }

    /// <summary>Waits for the work no longer than <paramref name="limit"/>; work that is already done costs nothing.</summary>
    public static ValueTask<T> Bounded<T>(ValueTask<T> work, CancellationToken limit) =>
        work.IsCompleted ? work : new(work.AsTask().WaitAsync(limit));

    public static Task Bounded(ValueTask work, CancellationToken limit) =>
        work.IsCompleted ? work.AsTask() : work.AsTask().WaitAsync(limit);

    public void Dispose() { foreach (var s in _sources) s.Dispose(); }
}
