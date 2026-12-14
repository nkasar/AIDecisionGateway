using System.Collections.Concurrent;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Decision.Engine;

/// <summary>The run ledger in process memory: one decision service node.</summary>
public sealed class InMemoryRunLedger(IOptions<RunLedgerOptions> options, TimeProvider? clock = null) : IRunLedger
{
    private readonly ConcurrentDictionary<string, (DateTimeOffset Expires, ImmutableSources Sources)> _entries = new(StringComparer.Ordinal);
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;

    public sealed record ImmutableSources(string[] Items);

    public ValueTask MarkTaintedAsync(RunKey key, string source, CancellationToken ct = default) => AddAsync(key, source);

    public ValueTask RaiseClassificationAsync(RunKey key, DataClassification classification, CancellationToken ct = default) =>
        AddAsync(key, RunLedgerMembers.Class(classification));

    private ValueTask AddAsync(RunKey key, string member)
    {
        var now = _clock.GetUtcNow();
        foreach (var (k, ttl) in options.Value.Entries(key))
            _entries.AddOrUpdate(k,
                _ => (now + ttl, new ImmutableSources([member])),
                (_, e) => (now + ttl, new ImmutableSources(e.Expires > now ? [.. e.Sources.Items.Union([member])] : [member])));
        if (_entries.Count > 100_000) foreach (var e in _entries.Where(e => e.Value.Expires <= now)) _entries.TryRemove(e.Key, out _);
        return ValueTask.CompletedTask;
    }

    public ValueTask<RunState> GetAsync(RunKey key, CancellationToken ct = default)
    {
        var now = _clock.GetUtcNow();
        var members = options.Value.Entries(key)
            .SelectMany(k => _entries.TryGetValue(k.Key, out var e) && e.Expires > now ? e.Sources.Items : []);
        return ValueTask.FromResult(RunLedgerMembers.ToState(members));
    }
}
