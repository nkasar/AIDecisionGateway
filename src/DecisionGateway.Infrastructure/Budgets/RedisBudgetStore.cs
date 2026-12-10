using DecisionGateway.Abstractions;
using StackExchange.Redis;

namespace DecisionGateway.Infrastructure.Budgets;

/// <summary>
/// Budget counters in Redis, shared by every PDP node. One Lua script checks every counter of a call and charges them
/// all, or none, so concurrent calls can't both take the last unit. Keys live under <c>dg:budget:</c> and expire with
/// their window. (In a Redis cluster, one call's keys would need a common hash tag; the compose stack runs one node.)
/// </summary>
public sealed class RedisBudgetStore(IConnectionMultiplexer redis) : IBudgetStore
{
    public const string Prefix = "dg:budget:";

    // KEYS: one per counter. ARGV: now (ms), then per counter: kind, limit, amount, expiresAt (ms), windowMs, member.
    // Window counters ('w') are strings; Deadline ('d') strings holding the first call's time; Sliding ('s') sorted sets
    // of call times, trimmed to the window, so they count exactly and hold at most `limit` entries.
    // Returns {0, used...} when charged, or {i, used, retryAt ms or 0} for the first counter (1-based) without room.
    private const string ConsumeScript = """
        local now = tonumber(ARGV[1])
        local n = (#ARGV - 1) / 6
        local used = {}
        for i = 1, n do
          local b = 1 + (i - 1) * 6
          local kind, limit, amount, window = ARGV[b + 1], tonumber(ARGV[b + 2]), tonumber(ARGV[b + 3]), tonumber(ARGV[b + 5])
          local key = KEYS[i]
          if kind == 'd' then
            local start = tonumber(redis.call('GET', key) or ARGV[1])
            local elapsed = now - start
            if elapsed > limit then return {i, elapsed, 0} end
            used[i] = elapsed
          elseif kind == 's' then
            redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
            local count = redis.call('ZCARD', key)
            if count + 1 > limit then
              local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
              local retry = 0
              if #oldest > 0 then retry = tonumber(oldest[2]) + window end
              return {i, count, retry}
            end
            used[i] = count + 1
          else
            local cur = tonumber(redis.call('GET', key) or '0')
            if cur + amount > limit then return {i, cur, 0} end
            used[i] = cur + amount
          end
        end
        for i = 1, n do
          local b = 1 + (i - 1) * 6
          local key, kind = KEYS[i], ARGV[b + 1]
          if kind == 'd' then redis.call('SET', key, ARGV[1], 'NX')
          elseif kind == 's' then redis.call('ZADD', key, now, ARGV[b + 6])
          else redis.call('INCRBY', key, ARGV[b + 3]) end
          redis.call('PEXPIREAT', key, ARGV[b + 4])
        end
        local out = {0}
        for i = 1, n do out[i + 1] = used[i] end
        return out
        """;

    // KEYS: counters to give back; ARGV: their amounts. Never creates a key (a refund after expiry is moot).
    private const string ReleaseScript = """
        for i = 1, #KEYS do
          if redis.call('EXISTS', KEYS[i]) == 1 then
            local v = redis.call('DECRBY', KEYS[i], ARGV[i])
            if v < 0 then redis.call('SET', KEYS[i], 0, 'KEEPTTL') end
          end
        end
        return 0
        """;

    public async ValueTask<BudgetResult> TryConsumeAsync(IReadOnlyList<BudgetCounter> counters, DateTimeOffset now, CancellationToken ct = default)
    {
        var keys = new RedisKey[counters.Count];
        var args = new RedisValue[1 + counters.Count * 6];
        args[0] = now.ToUnixTimeMilliseconds();
        for (var i = 0; i < counters.Count; i++)
        {
            var c = counters[i];
            keys[i] = Prefix + c.Key;
            var b = 1 + i * 6;
            args[b] = c.Kind switch { CounterKind.Deadline => "d", CounterKind.Sliding => "s", _ => "w" };
            args[b + 1] = c.Limit;
            args[b + 2] = c.Amount;
            args[b + 3] = c.ExpiresAt.ToUnixTimeMilliseconds();
            args[b + 4] = c.WindowMs;
            args[b + 5] = Guid.NewGuid().ToString("N");   // a Sliding log entry; two calls in the same millisecond both count
        }

        var result = (RedisResult[])(await redis.GetDatabase().ScriptEvaluateAsync(ConsumeScript, keys, args))!;
        var first = (int)result[0];
        if (first > 0)
        {
            var retry = (long)result[2];
            return new BudgetResult(counters[first - 1], [], retry > 0 ? DateTimeOffset.FromUnixTimeMilliseconds(retry) : null);
        }
        return new BudgetResult(null, result.Skip(1).Select(r => (long)r).ToArray());
    }

    public async ValueTask ReleaseAsync(IReadOnlyList<BudgetCounter> counters, CancellationToken ct = default)
    {
        var refund = counters.Where(c => c.Refundable && c.Kind == CounterKind.Window && c.Amount > 0).ToArray();
        if (refund.Length == 0) return;
        await redis.GetDatabase().ScriptEvaluateAsync(ReleaseScript,
            refund.Select(c => (RedisKey)(Prefix + c.Key)).ToArray(),
            refund.Select(c => (RedisValue)c.Amount).ToArray());
    }
}
