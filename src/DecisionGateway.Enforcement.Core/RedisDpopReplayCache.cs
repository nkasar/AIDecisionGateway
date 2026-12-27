using DecisionGateway.Abstractions;
using Microsoft.Extensions.Logging;
using StackExchange.Redis;

namespace DecisionGateway.Enforcement.Core;

/// <summary>
/// The DPoP replay cache in Redis (P3.7): every replica of an enforcement point or the decision service sees the
/// same used proofs, so a proof works once whichever node it reaches. A proof's <c>htu</c> binds it to one URL, so
/// services can share the key space. While Redis can't be reached, proofs are checked in this process (replay is still
/// caught on this node, not across nodes) and a warning is logged, rather than refusing every bound token.
/// No thread waits for Redis: when every request held one, the thread pool ran out, the reply itself found no thread to
/// be read on, and calls timed out after 5 s though Redis had answered (docs/perf, soak).
/// </summary>
public sealed class RedisDpopReplayCache(IConnectionMultiplexer redis, TimeProvider clock, ILogger<RedisDpopReplayCache> logger) : IDpopReplayCache
{
    private readonly InMemoryDpopReplayCache _local = new(clock);
    private long _lastWarning;

    public async ValueTask<bool> TryUseAsync(string key, DateTimeOffset until)
    {
        var ttl = until - clock.GetUtcNow();
        if (ttl <= TimeSpan.Zero) ttl = TimeSpan.FromSeconds(1);
        try
        {
            var fresh = await redis.GetDatabase().StringSetAsync("dg:dpop:" + key, "1", ttl, When.NotExists);
            // Also remember it here, so a fallback after an outage still knows proofs used just before it.
            _local.TryUse(key, until);
            return fresh;
        }
        catch (Exception ex) when (ex is RedisException or TimeoutException)
        {
            var now = clock.GetUtcNow().ToUnixTimeSeconds();
            if (Interlocked.Exchange(ref _lastWarning, now) < now - 30)
                logger.LogWarning(ex, "Redis is unavailable for the DPoP replay cache; checking proofs on this node only");
            return _local.TryUse(key, until);
        }
    }
}
