using System.Globalization;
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

    // KEYS: per counter, its key and its previous-window key. ARGV: now (ms), then per counter: kind, limit, amount, expiresAt (ms), weight.
    // Returns {0, used...} when charged, or {i, used} for the first counter (1-based) without room.
    private const string ConsumeScript = """
        local now = tonumber(ARGV[1])
        local n = (#ARGV - 1) / 5
        local used = {}
        for i = 1, n do
          local b = 1 + (i - 1) * 5
          local kind, limit, amount, weight = ARGV[b + 1], tonumber(ARGV[b + 2]), tonumber(ARGV[b + 3]), tonumber(ARGV[b + 5])
          local key = KEYS[2 * i - 1]
          if kind == 'd' then
            local start = tonumber(redis.call('GET', key) or ARGV[1])
            local elapsed = now - start
            if elapsed > limit then return {i, elapsed} end
            used[i] = elapsed
          else
            local cur = tonumber(redis.call('GET', key) or '0')
            if weight > 0 then cur = cur + math.floor(tonumber(redis.call('GET', KEYS[2 * i]) or '0') * weight) end
            if cur + amount > limit then return {i, cur} end
            used[i] = cur + amount
          end
        end
        for i = 1, n do
          local b = 1 + (i - 1) * 5
          local key = KEYS[2 * i - 1]
          if ARGV[b + 1] == 'd' then redis.call('SET', key, ARGV[1], 'NX') else redis.call('INCRBY', key, ARGV[b + 3]) end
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
        var keys = new RedisKey[counters.Count * 2];
        var args = new RedisValue[1 + counters.Count * 5];
        args[0] = now.ToUnixTimeMilliseconds();
        for (var i = 0; i < counters.Count; i++)
        {
            var c = counters[i];
            keys[2 * i] = Prefix + c.Key;
            // An unused second key still has to be a key; the script only reads it when the weight is above zero.
            keys[2 * i + 1] = Prefix + (c.PreviousKey ?? c.Key);
            var b = 1 + i * 5;
            args[b] = c.Kind == CounterKind.Deadline ? "d" : "w";
            args[b + 1] = c.Limit;
            args[b + 2] = c.Amount;
            args[b + 3] = c.ExpiresAt.ToUnixTimeMilliseconds();
            args[b + 4] = (c.PreviousKey is null ? 0 : c.PreviousWeight).ToString("R", CultureInfo.InvariantCulture);
        }

        var result = (RedisResult[])(await redis.GetDatabase().ScriptEvaluateAsync(ConsumeScript, keys, args))!;
        var first = (int)result[0];
        if (first > 0) return new BudgetResult(counters[first - 1], []);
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
