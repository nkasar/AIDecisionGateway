using System.Collections.Concurrent;
using DecisionGateway.Abstractions;

namespace DecisionGateway.Decision.Engine.Risk;

/// <summary>
/// Risk counters in process memory: one decision service node. Per-minute buckets; "the last minute" is the current
/// bucket plus the previous one weighted by how much of it is still inside the minute.
/// </summary>
public sealed class InMemoryRiskCounters : IRiskCounters
{
    private readonly ConcurrentDictionary<string, InMemoryRiskCounters> _tenants;

    public InMemoryRiskCounters() => _tenants = new(StringComparer.Ordinal) { [Tenancy.Default] = this };

    private InMemoryRiskCounters(ConcurrentDictionary<string, InMemoryRiskCounters> tenants) => _tenants = tenants;

    /// <summary>Each tenant has its own counters and pauses (P3.9).</summary>
    public IRiskCounters ForTenant(string tenant) => _tenants.GetOrAdd(tenant, _ => new InMemoryRiskCounters(_tenants));

    private readonly ConcurrentDictionary<string, long> _buckets = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, RiskPause> _pauses = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _seen = new(StringComparer.Ordinal);

    private static long Minute(DateTimeOffset t) => RiskWindows.Minute(t);
    private static int Minutes(TimeSpan window) => RiskWindows.Minutes(window);
    private static long SlidingMinute(long current, long previous, DateTimeOffset now) => RiskWindows.SlidingMinute(current, previous, now);

    public ValueTask<RiskSnapshot> SnapshotAsync(string agent, string subject, DateTimeOffset now, TimeSpan errorWindow, CancellationToken ct = default)
    {
        var m = Minute(now);
        var calls = SlidingMinute(Get($"c:{agent}:{m}"), Get($"c:{agent}:{m - 1}"), now);
        long errors = 0;
        for (var i = 0; i < Minutes(errorWindow); i++) errors += Get($"e:{agent}:{subject}:{m - i}");
        var pause = _pauses.TryGetValue(PauseKey(agent, subject), out var p) && p.Until > now ? p : null;
        Prune(m);
        return ValueTask.FromResult(new RiskSnapshot(calls, errors, pause));
    }

    public void CountCall(string agent, DateTimeOffset now) => _buckets.AddOrUpdate($"c:{agent}:{Minute(now)}", 1, (_, v) => v + 1);

    public ValueTask<long> CountErrorAsync(string agent, string subject, DateTimeOffset now, TimeSpan window, CancellationToken ct = default)
    {
        var m = Minute(now);
        _buckets.AddOrUpdate($"e:{agent}:{subject}:{m}", 1, (_, v) => v + 1);
        long errors = 0;
        for (var i = 0; i < Minutes(window); i++) errors += Get($"e:{agent}:{subject}:{m - i}");
        return ValueTask.FromResult(errors);
    }

    public ValueTask<bool> PauseAsync(RiskPause pause, CancellationToken ct = default)
    {
        var key = PauseKey(pause.Agent, pause.Subject);
        var added = false;
        _pauses.AddOrUpdate(key, _ => { added = true; return pause; }, (_, old) =>
        {
            if (old.Until > pause.Since) return old; // still paused
            added = true;
            return pause;
        });
        return ValueTask.FromResult(added);
    }

    public ValueTask<RiskPause?> GetPauseAsync(string agent, string subject, DateTimeOffset now, CancellationToken ct = default) =>
        ValueTask.FromResult(_pauses.TryGetValue(PauseKey(agent, subject), out var p) && p.Until > now ? p : null);

    public ValueTask<IReadOnlyList<RiskPause>> PausesAsync(DateTimeOffset now, CancellationToken ct = default) =>
        ValueTask.FromResult<IReadOnlyList<RiskPause>>([.. _pauses.Values.Where(p => p.Until > now).OrderBy(p => p.Since)]);

    public ValueTask<bool> LiftAsync(string agent, string subject, CancellationToken ct = default) =>
        ValueTask.FromResult(_pauses.TryRemove(PauseKey(agent, subject), out _));

    public ValueTask<bool> FirstTimeAsync(string key, TimeSpan ttl, CancellationToken ct = default)
    {
        var now = DateTimeOffset.UtcNow;
        var first = false;
        _seen.AddOrUpdate(key, _ => { first = true; return now + ttl; }, (_, until) =>
        {
            if (until > now) return until;
            first = true;
            return now + ttl;
        });
        return ValueTask.FromResult(first);
    }

    private long Get(string key) => _buckets.TryGetValue(key, out var v) ? v : 0;
    private static string PauseKey(string agent, string subject) => agent + "|" + subject;

    private void Prune(long minute)
    {
        if (_buckets.Count < 50_000) return;
        foreach (var k in _buckets.Keys)
            if (long.TryParse(k[(k.LastIndexOf(':') + 1)..], out var m) && m < minute - 60) _buckets.TryRemove(k, out _);
    }
}
