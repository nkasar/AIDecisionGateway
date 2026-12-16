using System.Text.Json;
using DecisionGateway.Abstractions;
using StackExchange.Redis;

namespace DecisionGateway.Infrastructure.Risk;

/// <summary>
/// Risk counters in Redis (P3.6), shared by every decision service replica. Per-minute buckets under <c>dg:risk:</c>
/// that expire on their own; a snapshot is one <c>MGET</c>; counting a call is fire-and-forget.
/// </summary>
/// <remarks>Each tenant's keys start with its <see cref="Tenancy.KeyPrefix"/> (P3.9).</remarks>
public sealed class RedisRiskCounters(IConnectionMultiplexer redis, string tenant = Tenancy.Default) : IRiskCounters
{
    private readonly string Prefix = "dg:risk:" + Tenancy.KeyPrefix(tenant);

    public IRiskCounters ForTenant(string other) => other == tenant ? this : new RedisRiskCounters(redis, other);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private IDatabase Db => redis.GetDatabase();

    private static long Minute(DateTimeOffset t) => RiskWindows.Minute(t);
    private static int Minutes(TimeSpan window) => RiskWindows.Minutes(window);
    private RedisKey Calls(string agent, long m) => $"{Prefix}c:{agent}:{m}";
    private RedisKey Errors(string agent, string subject, long m) => $"{Prefix}e:{agent}:{subject}:{m}";
    private RedisKey Pause(string agent, string subject) => $"{Prefix}pause:{agent}|{subject}";
    private string PauseIndex => Prefix + "pauses";

    public async ValueTask<RiskSnapshot> SnapshotAsync(string agent, string subject, DateTimeOffset now, TimeSpan errorWindow, CancellationToken ct = default)
    {
        var m = Minute(now);
        var n = Minutes(errorWindow);
        var keys = new RedisKey[3 + n];
        keys[0] = Calls(agent, m);
        keys[1] = Calls(agent, m - 1);
        keys[2] = Pause(agent, subject);
        for (var i = 0; i < n; i++) keys[3 + i] = Errors(agent, subject, m - i);
        var v = await Db.StringGetAsync(keys);
        long L(RedisValue x) => x.HasValue && long.TryParse((string?)x, out var l) ? l : 0;
        long errors = 0;
        for (var i = 0; i < n; i++) errors += L(v[3 + i]);
        var pause = v[2].HasValue ? JsonSerializer.Deserialize<RiskPause>((string)v[2]!, Json) : null;
        return new RiskSnapshot(
            RiskWindows.SlidingMinute(L(v[0]), L(v[1]), now), errors,
            pause is not null && pause.Until > now ? pause : null);
    }

    public void CountCall(string agent, DateTimeOffset now)
    {
        var key = Calls(agent, Minute(now));
        var db = Db;
        db.StringIncrement(key, flags: CommandFlags.FireAndForget);
        db.KeyExpire(key, TimeSpan.FromMinutes(3), flags: CommandFlags.FireAndForget);
    }

    public async ValueTask<long> CountErrorAsync(string agent, string subject, DateTimeOffset now, TimeSpan window, CancellationToken ct = default)
    {
        var m = Minute(now);
        var n = Minutes(window);
        var key = Errors(agent, subject, m);
        var db = Db;
        var tx = db.CreateTransaction();
        _ = tx.StringIncrementAsync(key);
        _ = tx.KeyExpireAsync(key, window + TimeSpan.FromMinutes(2));
        var others = n > 1 ? tx.StringGetAsync([.. Enumerable.Range(1, n - 1).Select(i => Errors(agent, subject, m - i))]) : null;
        var mine = tx.StringGetAsync(key);
        await tx.ExecuteAsync();
        long total = (long)await mine;
        if (others is not null)
            foreach (var x in await others) total += x.HasValue ? (long)x : 0;
        return total;
    }

    public async ValueTask<bool> PauseAsync(RiskPause pause, CancellationToken ct = default)
    {
        var ttl = pause.Until - pause.Since;
        var set = await Db.StringSetAsync(Pause(pause.Agent, pause.Subject), JsonSerializer.Serialize(pause, Json), ttl, When.NotExists);
        if (set) await Db.SortedSetAddAsync(PauseIndex, $"{pause.Agent}|{pause.Subject}", pause.Until.ToUnixTimeMilliseconds());
        return set;
    }

    public async ValueTask<RiskPause?> GetPauseAsync(string agent, string subject, DateTimeOffset now, CancellationToken ct = default)
    {
        var v = await Db.StringGetAsync(Pause(agent, subject));
        var p = v.HasValue ? JsonSerializer.Deserialize<RiskPause>((string)v!, Json) : null;
        return p is not null && p.Until > now ? p : null;
    }

    public async ValueTask<IReadOnlyList<RiskPause>> PausesAsync(DateTimeOffset now, CancellationToken ct = default)
    {
        var db = Db;
        await db.SortedSetRemoveRangeByScoreAsync(PauseIndex, double.NegativeInfinity, now.ToUnixTimeMilliseconds());
        var members = await db.SortedSetRangeByRankAsync(PauseIndex);
        if (members.Length == 0) return [];
        var values = await db.StringGetAsync([.. members.Select(m => (RedisKey)(Prefix + "pause:" + m))]);
        return
        [
            .. values.Where(v => v.HasValue).Select(v => JsonSerializer.Deserialize<RiskPause>((string)v!, Json)!)
                .Where(p => p.Until > now).OrderBy(p => p.Since)
        ];
    }

    public async ValueTask<bool> LiftAsync(string agent, string subject, CancellationToken ct = default)
    {
        await Db.SortedSetRemoveAsync(PauseIndex, $"{agent}|{subject}");
        return await Db.KeyDeleteAsync(Pause(agent, subject));
    }

    public async ValueTask<bool> FirstTimeAsync(string key, TimeSpan ttl, CancellationToken ct = default) =>
        await Db.StringSetAsync(Prefix + "once:" + key, "1", ttl, When.NotExists);
}
