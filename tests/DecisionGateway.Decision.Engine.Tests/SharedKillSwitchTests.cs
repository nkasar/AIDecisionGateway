using System.Collections.Concurrent;
using DecisionGateway.Abstractions;
using DecisionGateway.Infrastructure.KillSwitch;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using static DecisionGateway.Decision.Engine.Tests.TestHarness;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>The shared kill switch when a store is down, slow, or comes back empty. The real stores: KillSwitchStoreTests (integration).</summary>
public sealed class SharedKillSwitchTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class FakeStore : IFastKillSwitchStore, IDurableKillSwitchStore
    {
        public ConcurrentDictionary<string, KillSwitchEntry> Entries = new();
        public volatile bool Down, Hung;
        public int Reads;
        public readonly List<Action> Listeners = [];
        private readonly SemaphoreSlim _lock = new(1, 1);

        private async Task Answer()
        {
            if (Hung) await Task.Delay(Timeout.Infinite, CancellationToken.None);   // ignores its token, as Redis does
            if (Down) throw new InvalidOperationException("store down");
        }

        public async Task<IReadOnlyDictionary<string, KillSwitchEntry>> ReadAsync(CancellationToken ct)
        {
            Interlocked.Increment(ref Reads);
            await Answer();
            return new Dictionary<string, KillSwitchEntry>(Entries);
        }

        public async Task PutAsync(KillSwitchEntry entry, bool onlyIfMissing, CancellationToken ct)
        {
            await Answer();
            if (onlyIfMissing) Entries.TryAdd(KillSwitchKeys.Field(entry), entry); else Entries[KillSwitchKeys.Field(entry)] = entry;
        }

        public async Task<bool> RemoveAsync(string field, CancellationToken ct) { await Answer(); return Entries.TryRemove(field, out _); }

        public async Task AnnounceAsync() { await Answer(); foreach (var l in Listeners.ToArray()) l(); }
        public async Task ListenAsync(Action changed) { await Answer(); Listeners.Add(changed); }

        public async Task<T> ExclusiveAsync<T>(Func<IKillSwitchStore, Task<T>> work, CancellationToken ct)
        {
            await Answer();
            await _lock.WaitAsync(ct);
            var before = Entries.ToArray();
            try { return await work(this); }
            catch { Entries = new(before); throw; }   // as a transaction
            finally { _lock.Release(); }
        }
    }

    private static readonly KillSwitchEntry Stop = new(KillSwitchScope.Agent, "report-bot", "incident", "user:bob", DateTimeOffset.UtcNow);
    private readonly FakeStore _redis = new(), _postgres = new();

    private SharedKillSwitch Node(double cacheSeconds = 0, bool durable = true) => new(_redis, durable ? _postgres : null,
        Options.Create(new KillSwitchOptions { CacheSeconds = cacheSeconds }), NullLogger<SharedKillSwitch>.Instance)
        { StoreLimit = TimeSpan.FromMilliseconds(300), LookupWait = TimeSpan.FromMilliseconds(100) };

    private static async Task<bool> Stopped(SharedKillSwitch node) => await node.FindActiveAsync(Tenancy.Default, "report-bot", "kb.search", Ct) is not null;

    private static async Task Until(Func<bool> done)
    {
        for (var i = 0; i < 200 && !done(); i++) await Task.Delay(20, Ct);
        Assert.True(done());
    }

    [Fact]
    public async Task A_Redis_that_comes_back_empty_releases_nothing_and_gets_the_switch_back()
    {
        await Node().ActivateAsync(Stop, Ct);
        _redis.Entries.Clear();

        var node = Node();
        Assert.True(await Stopped(node));
        await Until(() => _redis.Entries.Count == 1);
    }

    [Fact]
    public async Task A_new_replica_refuses_until_the_lasting_store_was_read_once()
    {
        await Node().ActivateAsync(Stop, Ct);
        _postgres.Down = true;
        _redis.Entries.Clear();       // Redis answers, but has nothing: that proves nothing
        var node = Node();
        await Assert.ThrowsAsync<KillSwitchUnavailableException>(() => Stopped(node));
        await Assert.ThrowsAsync<KillSwitchUnavailableException>(async () => await node.ListAsync(Ct));

        _postgres.Down = false;
        Assert.True(await Stopped(node));
        _postgres.Down = _redis.Down = true;
        Assert.True(await Stopped(node));    // known now: the last known state holds through an outage
    }

    [Fact]
    public async Task A_new_replica_starts_from_PostgreSQL_while_Redis_is_down()
    {
        await Node().ActivateAsync(Stop, Ct);
        _redis.Down = true;
        Assert.True(await Stopped(Node()));
    }

    [Fact]
    public async Task Without_PostgreSQL_a_new_replica_refuses_until_Redis_was_read_once()
    {
        _redis.Down = true;
        var node = Node(durable: false);
        await Assert.ThrowsAsync<KillSwitchUnavailableException>(() => Stopped(node));
        _redis.Down = false;
        Assert.False(await Stopped(node));
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task Engaging_works_with_either_store_down_and_reaches_the_other_later(bool redisDown, bool postgresDown)
    {
        var (node, other) = (Node(), Node());
        Assert.False(await Stopped(node));
        Assert.False(await Stopped(other));
        (_redis.Down, _postgres.Down) = (redisDown, postgresDown);
        await node.ActivateAsync(Stop, Ct);
        Assert.True(await Stopped(node));
        Assert.True(await Stopped(other));

        _redis.Down = _postgres.Down = false;
        Assert.True(await Stopped(node));
        await Until(() => _redis.Entries.Count == 1 && _postgres.Entries.Count == 1);
    }

    [Fact]
    public async Task Engaging_with_no_store_says_so()
    {
        var node = Node();
        Assert.False(await Stopped(node));
        _redis.Down = _postgres.Down = true;
        await Assert.ThrowsAsync<KillSwitchUnavailableException>(async () => await node.ActivateAsync(Stop, Ct));
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task Releasing_needs_both_stores_or_the_switch_stays_engaged(bool redisDown, bool postgresDown)
    {
        var node = Node();
        await node.ActivateAsync(Stop, Ct);
        (_redis.Down, _postgres.Down) = (redisDown, postgresDown);
        await Assert.ThrowsAnyAsync<Exception>(async () => await node.DeactivateAsync(KillSwitchScope.Agent, "report-bot", Tenancy.Default, Ct));
        Assert.True(await Stopped(node));

        _redis.Down = _postgres.Down = false;
        Assert.True(await Stopped(node));
        Assert.True(await node.DeactivateAsync(KillSwitchScope.Agent, "report-bot", Tenancy.Default, Ct));
        Assert.False(await Stopped(node));
        await Task.Delay(100, Ct);           // no repair brings it back
        Assert.Empty(_redis.Entries);
        Assert.Empty(_postgres.Entries);
        Assert.False(await Stopped(Node()));
    }

    [Fact]
    public async Task A_change_reaches_the_other_replicas_at_once_and_they_read_once_per_period()
    {
        var (node, other) = (Node(cacheSeconds: 600), Node(cacheSeconds: 600));
        Assert.False(await Stopped(node));
        Assert.False(await Stopped(other));
        var reads = _postgres.Reads;
        for (var i = 0; i < 50; i++) Assert.False(await Stopped(other));
        Assert.Equal(reads, _postgres.Reads);

        await node.ActivateAsync(Stop, Ct);
        Assert.True(await Stopped(other));
        await node.DeactivateAsync(KillSwitchScope.Agent, "report-bot", Tenancy.Default, Ct);
        Assert.False(await Stopped(other));
    }

    [Fact]
    public async Task A_hung_store_holds_a_decision_up_briefly_and_the_others_not_at_all()
    {
        var node = Node(cacheSeconds: 0.5);
        await node.ActivateAsync(Stop, Ct);
        await Task.Delay(600, Ct);
        _redis.Hung = true;
        var clock = System.Diagnostics.Stopwatch.StartNew();
        for (var i = 0; i < 20; i++) Assert.True(await Stopped(node));
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(1.5), $"20 lookups took {clock.Elapsed}");   // 20 waits would take 2 s and more
    }

    private sealed class Unknown : IKillSwitch
    {
        public ValueTask<KillSwitchEntry?> FindActiveAsync(string tenant, string? agent, string tool, CancellationToken ct = default) => throw new KillSwitchUnavailableException();
        public ValueTask ActivateAsync(KillSwitchEntry entry, CancellationToken ct = default) => throw new NotSupportedException();
        public ValueTask<bool> DeactivateAsync(KillSwitchScope scope, string target, string tenant, CancellationToken ct = default) => throw new NotSupportedException();
        public ValueTask<IReadOnlyList<KillSwitchEntry>> ListAsync(CancellationToken ct = default) => throw new NotSupportedException();
    }

    [Fact]
    public async Task Unknown_switches_refuse_the_call_whatever_the_tier()
    {
        var ctx = new DecisionContext { Request = new DecisionRequest { Tool = "kb.search" }, Principal = Delegated("alice", "support-copilot"), Now = DateTimeOffset.UtcNow };
        var denied = Assert.IsType<StageResult.DenyResult>(await new KillSwitchStage(new Unknown()).EvaluateAsync(ctx, Ct));
        Assert.Equal("KILLSWITCH.UNAVAILABLE", denied.Reason.Code);
    }
}
