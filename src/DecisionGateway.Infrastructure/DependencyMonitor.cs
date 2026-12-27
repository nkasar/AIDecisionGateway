using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace DecisionGateway.Infrastructure;

/// <summary>Something the gateway needs that can't say itself that it is down: asked a question it must answer.</summary>
public sealed record DependencyProbe(string Name, Func<CancellationToken, Task> AskAsync);

/// <summary>
/// Asks each dependency every 10 s, so that an outage shows without waiting for a call to fail on it. One that is frozen
/// (takes connections, answers nothing) counts as down too.
/// </summary>
public sealed class DependencyMonitor : BackgroundService
{
    private static readonly TimeSpan Every = TimeSpan.FromSeconds(10);
    private readonly DependencyProbe[] _probes;
    private readonly ILogger<DependencyMonitor> _logger;
    private readonly TimeSpan _limit;
    private readonly ConcurrentDictionary<string, bool> _up = new();

    public DependencyMonitor(IEnumerable<DependencyProbe> probes, ILogger<DependencyMonitor> logger, IMeterFactory meters, TimeSpan? limit = null)
    {
        (_probes, _logger, _limit) = ([.. probes], logger, limit ?? TimeSpan.FromSeconds(3));
        meters.Create("DecisionGateway.Dependencies").CreateObservableGauge("gateway.dependency.up",
            () => _up.Select(p => new Measurement<int>(p.Value ? 1 : 0, new KeyValuePair<string, object?>("gateway.dependency", p.Key))),
            null, "1 when the dependency answered the last question, 0 when it didn't.");
    }

    protected override async Task ExecuteAsync(CancellationToken stopping)
    {
        if (_probes.Length == 0) return;
        try
        {
            while (true)
            {
                await AskAllAsync(stopping);
                await Task.Delay(Every, stopping);
            }
        }
        catch (OperationCanceledException) when (stopping.IsCancellationRequested) { }
    }

    internal Task AskAllAsync(CancellationToken ct) => Task.WhenAll(_probes.Select(p => AskAsync(p, ct)));

    private async Task AskAsync(DependencyProbe probe, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(_limit);
        Exception? error = null;
        // Not only the token: a client may take its time to give up.
        try { await Task.Run(() => probe.AskAsync(limit.Token), limit.Token).WaitAsync(limit.Token); }
        catch (Exception ex) { error = ex; }
        ct.ThrowIfCancellationRequested();
        var before = _up.TryGetValue(probe.Name, out var was) ? was : (bool?)null;
        _up[probe.Name] = error is null;
        if (error is not null && before != false) _logger.LogError(error, "{Dependency} doesn't answer", probe.Name);
        else if (error is null && before == false) _logger.LogInformation("{Dependency} answers again", probe.Name);
    }
}
