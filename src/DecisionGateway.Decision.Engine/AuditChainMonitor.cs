using System.Diagnostics.Metrics;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Decision.Engine;

public sealed class AuditChainMonitorOptions
{
    public const string Section = "Gateway:Audit:ChainCheck";

    /// <summary>How often the whole audit chain is checked. It reads every record. 0: never.</summary>
    public double EveryHours { get; set; } = 24;

    /// <summary>The first check, this long after the start.</summary>
    public double FirstAfterMinutes { get; set; } = 5;

    /// <summary>When a check couldn't finish, the next try.</summary>
    public double RetryMinutes { get; set; } = 15;
}

/// <summary>
/// Checks the audit chain regularly, so that a changed or deleted record is noticed without anyone asking. It only
/// reports (metrics and log): stopping the gateway is for people to decide.
/// </summary>
public sealed class AuditChainMonitor : BackgroundService
{
    private readonly IAuditSink _audit;
    private readonly AuditChainMonitorOptions _options;
    private readonly ILogger<AuditChainMonitor> _logger;
    private readonly TimeProvider _clock;
    private long _lastFinished;   // timestamp; the start until a check has finished
    private volatile bool _broken;

    public AuditChainMonitor(IAuditSink audit, IOptions<AuditChainMonitorOptions> options, ILogger<AuditChainMonitor> logger, TimeProvider clock, IMeterFactory? meters = null)
    {
        (_audit, _options, _logger, _clock) = (audit, options.Value, logger, clock);
        _lastFinished = clock.GetTimestamp();
        if (_options.EveryHours <= 0) return;
        var meter = meters?.Create(DecisionMetrics.MeterName);
        meter?.CreateObservableGauge("gateway.audit.chain.broken", () => _broken ? 1 : 0, null, "1 when the last check of the audit chain found a changed or missing record.");
        meter?.CreateObservableGauge("gateway.audit.chain.unchecked", () => Unchecked.TotalSeconds, "s", "Time since the audit chain was last checked to the end (or since the start).");
    }

    public bool Broken => _broken;
    public TimeSpan Unchecked => _clock.GetElapsedTime(Interlocked.Read(ref _lastFinished));

    protected override async Task ExecuteAsync(CancellationToken stopping)
    {
        if (_options.EveryHours <= 0) return;
        try
        {
            await Task.Delay(TimeSpan.FromMinutes(_options.FirstAfterMinutes), _clock, stopping);
            while (true)
                await Task.Delay(await CheckAsync(stopping) ? TimeSpan.FromHours(_options.EveryHours) : TimeSpan.FromMinutes(_options.RetryMinutes), _clock, stopping);
        }
        catch (OperationCanceledException) when (stopping.IsCancellationRequested) { }
    }

    /// <summary>One check. False when it couldn't finish.</summary>
    internal async Task<bool> CheckAsync(CancellationToken ct)
    {
        try
        {
            var result = await _audit.VerifyAsync(ct);
            _broken = !result.Valid;
            Interlocked.Exchange(ref _lastFinished, _clock.GetTimestamp());
            if (_broken) _logger.LogCritical("The audit chain is broken: {Result}", result);
            else _logger.LogInformation("The audit chain is intact: {Count} records checked", result.RecordsChecked);
            return true;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            _logger.LogWarning(ex, "The audit chain couldn't be checked; trying again in {Minutes} minutes", _options.RetryMinutes);
            return false;
        }
    }
}
