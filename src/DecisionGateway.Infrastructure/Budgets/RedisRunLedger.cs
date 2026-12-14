using DecisionGateway.Abstractions;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace DecisionGateway.Infrastructure.Budgets;

/// <summary>
/// The run ledger in Redis (P3.4, P3.3), shared by every decision service node: one set per run and per agent and user,
/// holding the tainting sources and the classifications seen (<see cref="RunLedgerMembers"/>), each expiring as
/// <see cref="RunLedgerOptions.Entries"/> says (ADR 0012).
/// </summary>
public sealed class RedisRunLedger(IConnectionMultiplexer redis, IOptions<RunLedgerOptions> options) : IRunLedger
{
    private static RedisKey Key(string k) => "dg:ledger:" + k;

    public ValueTask MarkTaintedAsync(RunKey key, string source, CancellationToken ct = default) => AddAsync(key, source);

    public ValueTask RaiseClassificationAsync(RunKey key, DataClassification classification, CancellationToken ct = default) =>
        AddAsync(key, RunLedgerMembers.Class(classification));

    private async ValueTask AddAsync(RunKey key, string member)
    {
        var tx = redis.GetDatabase().CreateTransaction();
        var writes = options.Value.Entries(key)
            .SelectMany(e => new Task[] { tx.SetAddAsync(Key(e.Key), member), tx.KeyExpireAsync(Key(e.Key), e.Ttl) }).ToList();
        if (!await tx.ExecuteAsync()) throw new InvalidOperationException("Run ledger update was not applied.");
        await Task.WhenAll(writes);
    }

    public async ValueTask<RunState> GetAsync(RunKey key, CancellationToken ct = default)
    {
        var db = redis.GetDatabase();
        var sets = await Task.WhenAll(options.Value.Entries(key).Select(e => db.SetMembersAsync(Key(e.Key))));
        return RunLedgerMembers.ToState(sets.SelectMany(s => s).Select(v => (string)v!));
    }
}
