using System.Collections.Concurrent;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Decision.Engine;

/// <summary>Builds the Consent Center link a RequireConsent answer carries.</summary>
public sealed class ConsentLinks(IOptions<ConsentOptions> options)
{
    public string? UrlFor(ConsentNeeded c)
    {
        if (string.IsNullOrWhiteSpace(options.Value.PortalUrl)) return null;
        var query = $"agent={Uri.EscapeDataString(c.Agent)}&tool={Uri.EscapeDataString(c.Tool)}";
        if (c.Task is { Length: > 0 } task) query += $"&task={Uri.EscapeDataString(task)}";
        // The portal routes by URL fragment, which also keeps the query out of server logs.
        return $"{options.Value.PortalUrl.TrimEnd('/')}/#consent?{query}";
    }
}

/// <summary>Token revocations in this process only (tests, one node). Compose with Redis shares them between nodes.</summary>
public sealed class InMemoryTokenRevocations(TimeProvider clock, IOptions<ConsentOptions>? options = null) : ITokenRevocations
{
    private readonly ConcurrentDictionary<(string, string), DateTimeOffset> _cutoffs = new();
    private ConcurrentDictionary<string, InMemoryTokenRevocations>? _tenants;

    /// <summary>Each tenant has its own revocations (P3.9).</summary>
    public ITokenRevocations ForTenant(string tenant)
    {
        if (_tenants is null) Interlocked.CompareExchange(ref _tenants, new(StringComparer.Ordinal) { [Tenancy.Default] = this }, null);
        return _tenants.GetOrAdd(tenant, _ => new InMemoryTokenRevocations(clock, options) { _tenants = _tenants });
    }
    private TimeSpan Keep => TimeSpan.FromSeconds(options?.Value.RevokedTokenSeconds ?? 900);

    public ValueTask RevokeAsync(string user, string agent, DateTimeOffset before, CancellationToken ct = default)
    {
        _cutoffs.AddOrUpdate((user, agent), before, (_, old) => before > old ? before : old);
        return ValueTask.CompletedTask;
    }

    public ValueTask<DateTimeOffset?> RevokedBeforeAsync(string user, string agent, CancellationToken ct = default)
    {
        if (!_cutoffs.TryGetValue((user, agent), out var cutoff)) return ValueTask.FromResult<DateTimeOffset?>(null);
        if (clock.GetUtcNow() - cutoff > Keep)
        {
            _cutoffs.TryRemove(new KeyValuePair<(string, string), DateTimeOffset>((user, agent), cutoff));
            return ValueTask.FromResult<DateTimeOffset?>(null);
        }
        return ValueTask.FromResult<DateTimeOffset?>(cutoff);
    }
}
