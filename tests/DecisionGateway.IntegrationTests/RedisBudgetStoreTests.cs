using DecisionGateway.Abstractions;
using DecisionGateway.Infrastructure.Budgets;
using DotNet.Testcontainers.Builders;
using DotNet.Testcontainers.Containers;
using StackExchange.Redis;

namespace DecisionGateway.IntegrationTests;

/// <summary>Runs the budget Lua scripts against a real Redis.</summary>
public sealed class RedisBudgetStoreTests : IAsyncLifetime
{
    private IContainer _redis = null!;
    private ConnectionMultiplexer _mux = null!;
    private RedisBudgetStore _store = null!;
    private static readonly DateTimeOffset Now = new(2026, 12, 9, 12, 0, 10, TimeSpan.Zero);
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync()
    {
        _redis = new ContainerBuilder("redis:7-alpine")
            .WithPortBinding(6379, true)
            .WithWaitStrategy(Wait.ForUnixContainer().UntilMessageIsLogged("Ready to accept connections"))
            .Build();
        await _redis.StartAsync();
        _mux = await ConnectionMultiplexer.ConnectAsync($"{_redis.Hostname}:{_redis.GetMappedPublicPort(6379)}");
        _store = new RedisBudgetStore(_mux);
    }

    public async ValueTask DisposeAsync()
    {
        await _mux.DisposeAsync();
        await _redis.DisposeAsync();
    }

    // Far-future expiry, so Redis (which uses its own clock) keeps the keys for the test.
    private static readonly DateTimeOffset Later = DateTimeOffset.UtcNow.AddHours(1);

    private static BudgetCounter Window(string key, long limit, long amount = 1, bool refundable = true) =>
        new(key, BudgetCodes.Quota, limit, amount, Later, refundable);

    [Fact]
    public async Task Charges_every_counter_or_none()
    {
        Assert.True((await _store.TryConsumeAsync([Window("t1:a", 5), Window("t1:b", 1)], Now, Ct)).Allowed);
        var refused = await _store.TryConsumeAsync([Window("t1:a", 5), Window("t1:b", 1)], Now, Ct);
        Assert.Equal("t1:b", refused.Exceeded!.Key);

        var db = _mux.GetDatabase();
        Assert.Equal(1, (long)await db.StringGetAsync(RedisBudgetStore.Prefix + "t1:a")); // not charged by the refused call
        Assert.True((await db.KeyTimeToLiveAsync(RedisBudgetStore.Prefix + "t1:a")) > TimeSpan.FromMinutes(50));
    }

    [Fact]
    public async Task Concurrent_calls_never_overshoot_the_limit()
    {
        var results = await Task.WhenAll(Enumerable.Range(0, 50).Select(_ => _store.TryConsumeAsync([Window("t2:c", 20)], Now, Ct).AsTask()));
        Assert.Equal(20, results.Count(r => r.Allowed));
        Assert.Equal(20, (long)await _mux.GetDatabase().StringGetAsync(RedisBudgetStore.Prefix + "t2:c"));
    }

    [Fact]
    public async Task Release_gives_back_refundable_amounts_and_never_goes_below_zero()
    {
        var cost = Window("t3:cost", 1_000_000, amount: 400_000);
        await _store.TryConsumeAsync([cost], Now, Ct);
        await _store.TryConsumeAsync([cost], Now, Ct);
        Assert.False((await _store.TryConsumeAsync([cost], Now, Ct)).Allowed);

        await _store.ReleaseAsync([cost], Ct);
        Assert.Equal([800_000L], (await _store.TryConsumeAsync([cost], Now, Ct)).Used);

        await _store.ReleaseAsync([Window("t3:other", 5), Window("t3:rate", 5, refundable: false)], Ct);
        Assert.False(await _mux.GetDatabase().KeyExistsAsync(RedisBudgetStore.Prefix + "t3:other")); // release never creates keys
    }

    [Fact]
    public async Task Sliding_windows_count_exactly_and_deadlines_remember_the_first_call()
    {
        // 3 calls a minute: 3 just before a minute boundary, then one just after it is still refused.
        var sliding = new BudgetCounter("t4:loop", BudgetCodes.Loop, 3, 1, Later, false, CounterKind.Sliding, WindowMs: 60_000);
        var late = new DateTimeOffset(2026, 12, 9, 12, 0, 58, TimeSpan.Zero);
        for (var i = 0; i < 3; i++) Assert.True((await _store.TryConsumeAsync([sliding], late.AddMilliseconds(i), Ct)).Allowed);
        var refused = await _store.TryConsumeAsync([sliding], late.AddSeconds(5), Ct);
        Assert.Equal(BudgetCodes.Loop, refused.Exceeded!.Code);
        Assert.Equal(late.AddSeconds(60), refused.RetryAt); // when the oldest call leaves the window
        Assert.Equal(3, await _mux.GetDatabase().SortedSetLengthAsync(RedisBudgetStore.Prefix + "t4:loop")); // the refused call isn't logged
        Assert.Equal([1L], (await _store.TryConsumeAsync([sliding], late.AddSeconds(61), Ct)).Used); // the 3 have left the window

        var deadline = new BudgetCounter("t4:run", BudgetCodes.Run, 60_000, 0, Later, false, CounterKind.Deadline);
        Assert.True((await _store.TryConsumeAsync([deadline], Now, Ct)).Allowed);
        Assert.Equal([30_000L], (await _store.TryConsumeAsync([deadline], Now.AddSeconds(30), Ct)).Used);
        Assert.False((await _store.TryConsumeAsync([deadline], Now.AddSeconds(61), Ct)).Allowed);
    }

    [Fact]
    public async Task Totals_add_up_atomically_over_a_sliding_window()
    {
        var totals = new RedisTotalStore(_mux);
        TotalEntry Entry(string key, long units) => new(key, Guid.NewGuid().ToString("N"), units, TimeSpan.FromHours(24));

        // 50 at once: every total is a different one, so no two calls can think they are the same part of the limit.
        var seen = await Task.WhenAll(Enumerable.Range(0, 50).Select(_ => totals.AddAsync(Entry("t6:a", 10), Now, Ct).AsTask()));
        Assert.Equal(Enumerable.Range(1, 50).Select(i => i * 10L), seen.Order());

        // Large amounts stay exact, and a call that is taken back no longer counts.
        var big = Entry("t6:b", 9_000_000_000_000);
        Assert.Equal(9_000_000_000_000, await totals.AddAsync(big, Now, Ct));
        Assert.Equal(9_000_000_000_001, await totals.AddAsync(Entry("t6:b", 1), Now, Ct));
        await totals.RemoveAsync(big, Ct);
        Assert.Equal(3, await totals.AddAsync(Entry("t6:b", 2), Now, Ct));

        // It slides: 24 hours later only the newcomer counts.
        Assert.Equal(7, await totals.AddAsync(Entry("t6:b", 7), Now.AddHours(24), Ct));
        Assert.True(await _mux.GetDatabase().KeyTimeToLiveAsync(RedisBudgetStore.Prefix + "t6:b") > TimeSpan.FromHours(23));
    }

    [Fact]
    public async Task The_redis_run_ledger_keeps_taint_per_run_with_an_expiry()
    {
        var ledger = new RedisRunLedger(_mux, Microsoft.Extensions.Options.Options.Create(new RunLedgerOptions()));
        var run1 = RunKey.Of("contoso", "user:bob", ["agent:support-copilot"], "ledger-run-1");
        var run2 = RunKey.Of("contoso", "user:bob", ["agent:support-copilot"], "ledger-run-2");

        Assert.Equal(RunState.Clean, await ledger.GetAsync(run1, Ct));
        await ledger.MarkTaintedAsync(run1, "tickets.get", Ct);
        await ledger.MarkTaintedAsync(run1, "tickets.get", Ct);
        await ledger.MarkTaintedAsync(run1, "kb.search", Ct);

        Assert.Equal(["kb.search", "tickets.get"], (await ledger.GetAsync(run1, Ct)).Sources);
        Assert.True((await ledger.GetAsync(run2, Ct)).Tainted);            // the agent and user's window
        Assert.False((await ledger.GetAsync(RunKey.Of("contoso", "user:alice", ["agent:support-copilot"], "ledger-run-1"), Ct)).Tainted);
        var db = _mux.GetDatabase();
        Assert.InRange((await db.KeyTimeToLiveAsync("dg:ledger:run:contoso:agent:support-copilot:user:bob:ledger-run-1"))!.Value, TimeSpan.FromHours(23), TimeSpan.FromHours(24));
        Assert.InRange((await db.KeyTimeToLiveAsync("dg:ledger:window:contoso:agent:support-copilot:user:bob"))!.Value, TimeSpan.FromMinutes(29), TimeSpan.FromMinutes(30));
    }

    [Fact]
    public async Task A_DPoP_proof_works_once_across_replicas_and_on_one_node_while_Redis_is_down()
    {
        // P3.7: two replicas share the cache; a proof used at one is refused at the other.
        var a = new DecisionGateway.Enforcement.Core.RedisDpopReplayCache(_mux, TimeProvider.System, Microsoft.Extensions.Logging.Abstractions.NullLogger<DecisionGateway.Enforcement.Core.RedisDpopReplayCache>.Instance);
        var b = new DecisionGateway.Enforcement.Core.RedisDpopReplayCache(_mux, TimeProvider.System, Microsoft.Extensions.Logging.Abstractions.NullLogger<DecisionGateway.Enforcement.Core.RedisDpopReplayCache>.Instance);
        var until = DateTimeOffset.UtcNow.AddMinutes(5);
        Assert.True(await a.TryUseAsync("jkt1:jti-1", until));
        Assert.False(await b.TryUseAsync("jkt1:jti-1", until));
        Assert.True(await b.TryUseAsync("jkt1:jti-2", until));
        Assert.True((await _mux.GetDatabase().KeyTimeToLiveAsync("dg:dpop:jkt1:jti-1")) is { } ttl && ttl <= TimeSpan.FromMinutes(5));

        // Redis gone: checked on this node only, never refusing everything.
        await using var dead = await ConnectionMultiplexer.ConnectAsync("127.0.0.1:1,abortConnect=false,connectTimeout=200,syncTimeout=200");
        var offline = new DecisionGateway.Enforcement.Core.RedisDpopReplayCache(dead, TimeProvider.System, Microsoft.Extensions.Logging.Abstractions.NullLogger<DecisionGateway.Enforcement.Core.RedisDpopReplayCache>.Instance);
        Assert.True(await offline.TryUseAsync("jkt1:jti-3", until));
        Assert.False(await offline.TryUseAsync("jkt1:jti-3", until));
    }
}
