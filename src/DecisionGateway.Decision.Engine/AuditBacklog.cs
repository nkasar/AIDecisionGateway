using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Text.Json;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Decision.Engine;

public sealed class AuditBacklogOptions
{
    public const string Section = "Gateway:Audit:Backlog";

    /// <summary>Most records waiting at once in this process. Beyond it, no audit, no permit, for every tier. 0: keep none.</summary>
    public int MaxRecords { get; set; } = 10_000;
}

/// <summary>
/// Audit records that couldn't be stored, for what goes ahead anyway: tier 0-1 calls, refusals, stopping traffic. They
/// are written, late but with their own time, once the store works again. Tier 2+ calls never depend on it: they aren't
/// permitted until their record is stored. Kept in memory: a process that is killed loses what waits; one that stops
/// tries once more, then puts the records in its log.
/// </summary>
public sealed class AuditBacklog : BackgroundService
{
    /// <summary>Added to the decision's id when its first record, a permit, was stored although the call was refused.</summary>
    internal const string RefusedSuffix = "_refused";
    private const int Together = 16;   // written at once; also the most database connections this takes
    private static readonly TimeSpan FirstPause = TimeSpan.FromSeconds(1), LongestPause = TimeSpan.FromSeconds(15), WriteLimit = TimeSpan.FromSeconds(30);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    private readonly IAuditSink _audit;
    private readonly ILogger<AuditBacklog> _logger;
    private readonly int _max;
    private readonly ConcurrentQueue<AuditRecord> _waiting = new();
    private long _lost;
    private int _count;

    public AuditBacklog(IAuditSink audit, IOptions<AuditBacklogOptions> options, ILogger<AuditBacklog> logger, IMeterFactory? meters = null)
    {
        (_audit, _logger, _max) = (audit, logger, options.Value.MaxRecords);
        var meter = meters?.Create(DecisionMetrics.MeterName);
        meter?.CreateObservableGauge("gateway.audit.waiting", () => Waiting, "{record}", "Audit records waiting for the store to work again.");
        // From 0, not from the first loss: an increase needs something before it.
        meter?.CreateObservableCounter("gateway.audit.not_stored", () => Interlocked.Read(ref _lost), "{record}", "Audit records that were not stored: the backlog was full, or the store refused them.");
    }

    /// <summary>Records waiting to be written.</summary>
    public int Waiting => Volatile.Read(ref _count);

    /// <summary>Keeps a record whose write failed with <paramref name="error"/>. False when it can't: full, or the store will never take it.</summary>
    public bool TryKeep(AuditRecord record, Exception error)
    {
        if (error is not AuditRecordRejectedException)
        {
            if (Interlocked.Increment(ref _count) <= _max)
            {
                _waiting.Enqueue(record);
                return true;
            }
            Interlocked.Decrement(ref _count);
        }
        Interlocked.Increment(ref _lost);
        return false;
    }

    protected override async Task ExecuteAsync(CancellationToken stopping)
    {
        var pause = FirstPause;
        while (true)
        {
            try { await Task.Delay(pause, stopping); }
            catch (OperationCanceledException) { return; }
            var before = Waiting;
            if (await DrainAsync(stopping))
            {
                if (before > 0) _logger.LogInformation("The audit store works again: {Count} waiting records written", before);
                pause = FirstPause;
                continue;
            }
            pause = TimeSpan.FromSeconds(Math.Min(LongestPause.TotalSeconds, pause.TotalSeconds * 2));
            _logger.LogWarning("{Count} audit records wait for the store; trying again in {Seconds} s", Waiting, pause.TotalSeconds);
        }
    }

    public override async Task StopAsync(CancellationToken ct)
    {
        await base.StopAsync(ct);
        // The audit store, registered earlier, stops after this and still takes them.
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(10));
        if (await DrainAsync(limit.Token)) return;
        while (_waiting.TryDequeue(out var r)) Lost(r, "the service stopped before the audit store worked again", null);
    }

    /// <summary>Writes what waits. False at the first failure (the rest keeps waiting); never throws.</summary>
    internal async Task<bool> DrainAsync(CancellationToken ct)
    {
        var together = 1;   // one first: while the store is down, don't take its connections from the decisions
        while (!_waiting.IsEmpty)
        {
            var batch = new List<AuditRecord>(together);
            while (batch.Count < together && _waiting.TryDequeue(out var r)) batch.Add(r);
            var stored = await Task.WhenAll(batch.Select(r => WriteAsync(r, ct)));
            for (var i = 0; i < batch.Count; i++)
                if (!stored[i]) _waiting.Enqueue(batch[i]);   // at the end, so one record can't hold up the others
            if (stored.Contains(false)) return false;
            together = Together;
        }
        return true;
    }

    /// <summary>True when the record is done with: stored, or refused for good.</summary>
    private async Task<bool> WriteAsync(AuditRecord record, CancellationToken ct)
    {
        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(WriteLimit);
            // The write that "failed" may have been committed with its answer lost: never store a decision twice.
            var stored = await _audit.GetAsync(record.DecisionId, limit.Token);
            // Stored as a permit that nobody got, because no answer came in time: say what was decided in the end.
            if (stored is not null && stored.Decision != record.Decision)
            {
                record = record with { DecisionId = record.DecisionId + RefusedSuffix };
                stored = await _audit.GetAsync(record.DecisionId, limit.Token);
            }
            if (stored is null) await _audit.AppendAsync(record, limit.Token);
        }
        catch (AuditRecordRejectedException ex) { Lost(record, "the audit store refuses it", ex); }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Audit record {DecisionId} still can't be written", record.DecisionId);
            return false;
        }
        Interlocked.Decrement(ref _count);
        return true;
    }

    private void Lost(AuditRecord record, string why, Exception? ex)
    {
        Interlocked.Increment(ref _lost);
        _logger.LogCritical(ex, "Audit record {DecisionId} was not stored: {Why}. The record: {Record}", record.DecisionId, why, JsonSerializer.Serialize(record, Json));
    }
}
