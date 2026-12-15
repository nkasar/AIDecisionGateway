using Microsoft.Extensions.Caching.Hybrid;

namespace DecisionGateway.Decision.Fga;

/// <summary>
/// Drops cached FGA answers (registry changes, the admin flush). Every flush moves <see cref="Generation"/> on, which
/// <see cref="CachingFgaAuthorizer"/> puts in its keys: answers cached before the flush, or fetched before it and stored
/// after, are never read again. Removing by tag only frees their memory sooner.
/// </summary>
public sealed class FgaCacheInvalidator(HybridCache cache)
{
    private long _generation;

    /// <summary>Goes up at the start of every flush; part of every cache key.</summary>
    public long Generation => Interlocked.Read(ref _generation);

    public async Task FlushAsync(CancellationToken ct = default)
    {
        Interlocked.Increment(ref _generation);
        await cache.RemoveByTagAsync(CachingFgaAuthorizer.CacheTag, ct);
    }
}
