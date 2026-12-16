using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Caching.Hybrid;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Decision.Fga;

/// <summary>
/// Caches results of checks marked <see cref="FgaCheck.Cacheable"/> (tier 0-1 tools, no time-dependent context)
/// in this process only (HybridCache's L1, never the shared Redis L2). Misses are still sent as one batch.
/// Errors are never cached. Keys include the store and model id, so a new model starts a fresh cache.
/// <para>
/// Keys also include the flush count (<see cref="FgaCacheInvalidator.Generation"/>): a flush after a registry change
/// starts a fresh set of keys, and an answer fetched before the flush is stored under the old key, where nothing reads
/// it. In memory only, because a replica only knows when it has itself caught up with a grant change: an answer
/// another replica stored in Redis may predate it (P3.7: a revoked grant could otherwise keep working there).
/// </para>
/// </summary>
public sealed class CachingFgaAuthorizer(
    IFgaAuthorizer inner,
    HybridCache cache,
    FgaState state,
    IOptions<OpenFgaOptions> options,
    FgaMetrics? metrics = null,
    FgaCacheInvalidator? invalidator = null,
    string tenant = Tenancy.Default) : IFgaAuthorizer
{
    /// <summary>The same cache over another tenant's store (keys start with the store id, so tenants never share answers).</summary>
    public IFgaAuthorizer ForTenant(string other) => other == tenant ? this
        : new CachingFgaAuthorizer(inner.ForTenant(other), cache, state, options, metrics, invalidator, other);

    public const string CacheTag = "fga";

    private static readonly HybridCacheEntryOptions ReadOnly = new()
    {
        Flags = HybridCacheEntryFlags.DisableUnderlyingData
              | HybridCacheEntryFlags.DisableLocalCacheWrite
              | HybridCacheEntryFlags.DisableDistributedCache
    };

    public sealed record CachedCheck(bool Allowed);

    public async Task<IReadOnlyList<FgaCheckResult>> CheckAsync(
        IReadOnlyList<FgaCheck> checks, FgaConsistency consistency, CancellationToken ct = default)
    {
        var results = new FgaCheckResult?[checks.Count];
        var generation = invalidator?.Generation ?? 0;   // reads and writes of this call use the same keys
        var misses = new List<int>();
        int hits = 0, bypassed = 0;

        for (var i = 0; i < checks.Count; i++)
        {
            if (!checks[i].Cacheable || consistency == FgaConsistency.HigherConsistency || state.For(tenant) is null)
            {
                misses.Add(i);
                bypassed++;
                continue;
            }
            var hit = await cache.GetOrCreateAsync<CachedCheck?>(
                Key(checks[i], generation), _ => ValueTask.FromResult<CachedCheck?>(null), ReadOnly, cancellationToken: ct);
            if (hit is null) misses.Add(i);
            else { results[i] = new FgaCheckResult(checks[i], hit.Allowed, FromCache: true); hits++; }
        }
        metrics?.Check("hit", hits);
        metrics?.Check("bypass", bypassed);
        metrics?.Check("miss", misses.Count - bypassed);

        if (misses.Count > 0)
        {
            var t0 = System.Diagnostics.Stopwatch.GetTimestamp();
            IReadOnlyList<FgaCheckResult> fresh;
            try { fresh = await inner.CheckAsync(misses.Select(i => checks[i]).ToList(), consistency, ct); }
            catch { metrics?.Batch(System.Diagnostics.Stopwatch.GetElapsedTime(t0).TotalMilliseconds, failed: true); throw; }
            metrics?.Batch(System.Diagnostics.Stopwatch.GetElapsedTime(t0).TotalMilliseconds, fresh.Any(r => r.Error is not null));
            var ttl = TimeSpan.FromSeconds(Math.Max(1, options.Value.CacheSeconds));
            var entry = new HybridCacheEntryOptions
            {
                Expiration = ttl, LocalCacheExpiration = ttl, Flags = HybridCacheEntryFlags.DisableDistributedCache
            };
            for (var j = 0; j < misses.Count; j++)
            {
                var r = fresh[j];
                results[misses[j]] = r;
                if (r.Check.Cacheable && r.Error is null && state.For(tenant) is not null)
                    await cache.SetAsync(Key(r.Check, generation), new CachedCheck(r.Allowed), entry, [CacheTag], ct);
            }
        }
        return results!;
    }

    private string Key(FgaCheck c, long generation)
    {
        var ctx = c.Context is { Count: > 0 }
            ? Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(c.Context.OrderBy(k => k.Key)))))[..16]
            : "-";
        // Contextual tuples change the answer (a user in different groups), so they are part of the key.
        var tuples = c.ContextualTuples is { Count: > 0 }
            ? Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join("\n", c.ContextualTuples.Select(t => t.ToString()).Order(StringComparer.Ordinal)))))[..16]
            : "-";
        var store = state.For(tenant);
        return $"fga:{store?.StoreId}:{store?.ModelId}:{generation}:{c.User}|{c.Relation}|{c.Object}|{ctx}|{tuples}";
    }
}
