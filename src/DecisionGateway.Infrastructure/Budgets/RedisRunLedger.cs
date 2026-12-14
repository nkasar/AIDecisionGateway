using DecisionGateway.Abstractions;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace DecisionGateway.Infrastructure.Budgets;

/// <summary>
/// The run ledger in Redis (P3.4), shared by every decision service node: one set of tainting tools per run and per
/// agent and user, each expiring as <see cref="RunLedgerOptions.Entries"/> says (ADR 0012).
/// </summary>
public sealed class RedisRunLedger(IConnectionMultiplexer redis, IOptions<RunLedgerOptions> options) : IRunLedger
{
    private static RedisKey Key(string k) => "dg:ledger:" + k;

    public async ValueTask MarkTaintedAsync(RunKey key, string source, CancellationToken ct = default)
    {
        var tx = redis.GetDatabase().CreateTransaction();
        var writes = options.Value.Entries(key)
            .SelectMany(e => new Task[] { tx.SetAddAsync(Key(e.Key), source), tx.KeyExpireAsync(Key(e.Key), e.Ttl) }).ToList();
        if (!await tx.ExecuteAsync()) throw new InvalidOperationException("Run ledger update was not applied.");
        await Task.WhenAll(writes);
    }

    public async ValueTask<RunState> GetAsync(RunKey key, CancellationToken ct = default)
    {
        var db = redis.GetDatabase();
        var sets = await Task.WhenAll(options.Value.Entries(key).Select(e => db.SetMembersAsync(Key(e.Key))));
        var sources = sets.SelectMany(s => s).Select(v => (string)v!).Distinct().Order(StringComparer.Ordinal).ToArray();
        return sources.Length > 0 ? new RunState(true, sources) : RunState.Clean;
    }
}
