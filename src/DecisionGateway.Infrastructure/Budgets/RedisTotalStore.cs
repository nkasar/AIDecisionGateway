using DecisionGateway.Abstractions;
using StackExchange.Redis;

namespace DecisionGateway.Infrastructure.Budgets;

/// <summary>
/// Totals in Redis, shared by every PDP node: one sorted set per user and resource, of the calls in the window by time, each
/// carrying its amount. One Lua script adds a call and adds up the set, so concurrent calls see each other. A set holds at
/// most what the tool's daily quota lets through, and expires with its window.
/// </summary>
public sealed class RedisTotalStore(IConnectionMultiplexer redis) : ITotalStore
{
    // KEYS: the set. ARGV: now (ms), window (ms), member "<id>:<units>". Returns the sum as text: Lua would round a large one.
    private const string AddScript = """
        redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', tonumber(ARGV[1]) - tonumber(ARGV[2]))
        redis.call('ZADD', KEYS[1], ARGV[1], ARGV[3])
        redis.call('PEXPIRE', KEYS[1], ARGV[2])
        local total = 0
        for _, m in ipairs(redis.call('ZRANGE', KEYS[1], 0, -1)) do total = total + tonumber(string.match(m, ':(%d+)$')) end
        return string.format('%.0f', total)
        """;

    public async ValueTask<long> AddAsync(TotalEntry entry, DateTimeOffset now, CancellationToken ct = default) =>
        long.Parse((string)(await redis.GetDatabase().ScriptEvaluateAsync(AddScript, [Key(entry)],
            [now.ToUnixTimeMilliseconds(), (long)entry.Window.TotalMilliseconds, Member(entry)]))!, System.Globalization.CultureInfo.InvariantCulture);

    public async ValueTask RemoveAsync(TotalEntry entry, CancellationToken ct = default) =>
        await redis.GetDatabase().SortedSetRemoveAsync(Key(entry), Member(entry));

    private static RedisKey Key(TotalEntry e) => RedisBudgetStore.Prefix + e.Key;
    private static RedisValue Member(TotalEntry e) => $"{e.Id}:{e.Units}";
}
