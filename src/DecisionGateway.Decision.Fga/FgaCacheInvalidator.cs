using Microsoft.Extensions.Caching.Hybrid;

namespace DecisionGateway.Decision.Fga;

/// <summary>
/// Drops cached FGA answers (registry changes, the admin flush) and counts the flushes, so
/// <see cref="CachingFgaAuthorizer"/> can tell that one happened while it was asking OpenFGA. An answer fetched before a
/// grant changed and stored after the flush would otherwise outlive the flush for the whole cache lifetime.
/// </summary>
public sealed class FgaCacheInvalidator(HybridCache cache)
{
    private long _generation;

    /// <summary>Goes up at the start of every flush.</summary>
    public long Generation => Interlocked.Read(ref _generation);

    public async Task FlushAsync(CancellationToken ct = default)
    {
        Interlocked.Increment(ref _generation);
        await cache.RemoveByTagAsync(CachingFgaAuthorizer.CacheTag, ct);
    }
}
