using System.Collections.Concurrent;
using System.Text.Json;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace DecisionGateway.Infrastructure.KillSwitch;

public sealed class KillSwitchOptions
{
    public const string Section = "Gateway:KillSwitch";

    /// <summary>How long a node may reuse its local snapshot of Redis kill-switch state.</summary>
    public double CacheSeconds { get; set; } = 1;
}

internal static class KillSwitchKeys
{
    /// <summary>
    /// Agent and tool switches are kept per tenant (P3.9): the default tenant's fields are those from before tenants
    /// (<c>agent:{agent}</c>), another tenant's start with its <see cref="Tenancy.KeyPrefix"/>.
    /// </summary>
    public static string Field(KillSwitchScope scope, string target, string tenant = Tenancy.Default) =>
        scope is KillSwitchScope.Agent or KillSwitchScope.Tool
            ? $"{scope.ToString().ToLowerInvariant()}:{Tenancy.KeyPrefix(tenant)}{target}"
            : $"{scope.ToString().ToLowerInvariant()}:{target}";

    public static string Field(KillSwitchEntry e) => Field(e.Scope, e.Target, e.Tenant ?? Tenancy.Default);

    public static IEnumerable<string> Candidates(string tenant, string? agent, string tool)
    {
        yield return Field(KillSwitchScope.Global, "*");
        yield return Field(KillSwitchScope.Tenant, tenant);
        if (agent is not null) yield return Field(KillSwitchScope.Agent, agent, tenant);
        yield return Field(KillSwitchScope.Tool, tool, tenant);
    }
}

/// <summary>Single-node kill switch. State is lost on restart.</summary>
public sealed class InMemoryKillSwitch : IKillSwitch
{
    private readonly ConcurrentDictionary<string, KillSwitchEntry> _entries = new();

    public ValueTask<KillSwitchEntry?> FindActiveAsync(string tenant, string? agent, string tool, CancellationToken ct = default)
    {
        foreach (var key in KillSwitchKeys.Candidates(tenant, agent, tool))
            if (_entries.TryGetValue(key, out var e)) return ValueTask.FromResult<KillSwitchEntry?>(e);
        return ValueTask.FromResult<KillSwitchEntry?>(null);
    }

    public ValueTask ActivateAsync(KillSwitchEntry entry, CancellationToken ct = default)
    {
        _entries[KillSwitchKeys.Field(entry)] = entry;
        return ValueTask.CompletedTask;
    }

    public ValueTask<bool> DeactivateAsync(KillSwitchScope scope, string target, string tenant, CancellationToken ct = default) =>
        ValueTask.FromResult(_entries.TryRemove(KillSwitchKeys.Field(scope, target, tenant), out _));

    public ValueTask<bool> DeactivateAsync(KillSwitchScope scope, string target, CancellationToken ct = default) =>
        DeactivateAsync(scope, target, Tenancy.Default, ct);

    public ValueTask<IReadOnlyList<KillSwitchEntry>> ListAsync(CancellationToken ct = default) =>
        ValueTask.FromResult<IReadOnlyList<KillSwitchEntry>>(_entries.Values.OrderBy(e => e.ActivatedAt).ToList());
}

/// <summary>
/// Cluster-wide kill switch stored in one Redis hash. Each node keeps a snapshot for
/// <see cref="KillSwitchOptions.CacheSeconds"/> and falls back to the last known state if Redis is down. A change made on
/// one node is announced on <see cref="Channel"/> (P3.7), so the other nodes drop their snapshot at once rather than
/// up to a second later.
/// </summary>
public sealed class RedisKillSwitch(IConnectionMultiplexer redis, IOptions<KillSwitchOptions> options, ILogger<RedisKillSwitch> logger) : IKillSwitch
{
    private const string HashKey = "dg:killswitch";
    public const string Channel = "dg:killswitch:changed";
    private int _subscribed;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    private volatile Snapshot _snapshot = new(new Dictionary<string, KillSwitchEntry>(), DateTimeOffset.MinValue);

    private sealed record Snapshot(IReadOnlyDictionary<string, KillSwitchEntry> Entries, DateTimeOffset LoadedAt);

    public async ValueTask<KillSwitchEntry?> FindActiveAsync(string tenant, string? agent, string tool, CancellationToken ct = default)
    {
        var snap = await GetSnapshotAsync();
        foreach (var key in KillSwitchKeys.Candidates(tenant, agent, tool))
            if (snap.Entries.TryGetValue(key, out var e)) return e;
        return null;
    }

    public async ValueTask ActivateAsync(KillSwitchEntry entry, CancellationToken ct = default)
    {
        await redis.GetDatabase().HashSetAsync(HashKey, KillSwitchKeys.Field(entry), JsonSerializer.Serialize(entry, Json));
        await RefreshAsync();
        await AnnounceAsync();
    }

    public ValueTask<bool> DeactivateAsync(KillSwitchScope scope, string target, CancellationToken ct = default) =>
        DeactivateAsync(scope, target, Tenancy.Default, ct);

    public async ValueTask<bool> DeactivateAsync(KillSwitchScope scope, string target, string tenant, CancellationToken ct = default)
    {
        var removed = await redis.GetDatabase().HashDeleteAsync(HashKey, KillSwitchKeys.Field(scope, target, tenant));
        await RefreshAsync();
        await AnnounceAsync();
        return removed;
    }

    public async ValueTask<IReadOnlyList<KillSwitchEntry>> ListAsync(CancellationToken ct = default) =>
        (await RefreshAsync()).Entries.Values.OrderBy(e => e.ActivatedAt).ToList();

    private async Task AnnounceAsync()
    {
        try { await redis.GetSubscriber().PublishAsync(RedisChannel.Literal(Channel), "1"); }
        catch (Exception ex) when (ex is RedisException or TimeoutException)
        {
            logger.LogWarning("Could not announce a kill switch change ({Error}); other nodes see it within {Seconds} s", ex.Message, options.Value.CacheSeconds);
        }
    }

    private void Subscribe()
    {
        if (Interlocked.Exchange(ref _subscribed, 1) == 1) return;
        _ = redis.GetSubscriber().SubscribeAsync(RedisChannel.Literal(Channel),
                (_, _) => _snapshot = _snapshot with { LoadedAt = DateTimeOffset.MinValue })
            .ContinueWith(t =>
            {
                Interlocked.Exchange(ref _subscribed, 0);   // try again on the next lookup
                logger.LogWarning("Not subscribed to kill switch changes ({Error})", t.Exception?.GetBaseException().Message);
            }, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
    }

    private async Task<Snapshot> GetSnapshotAsync()
    {
        Subscribe();
        var snap = _snapshot;
        if (DateTimeOffset.UtcNow - snap.LoadedAt < TimeSpan.FromSeconds(options.Value.CacheSeconds)) return snap;
        try
        {
            return await RefreshAsync();
        }
        catch (Exception ex) when (ex is RedisException or TimeoutException)
        {
            logger.LogWarning("Redis unavailable for kill switch ({Error}); using last known state from {LoadedAt}", ex.Message, snap.LoadedAt);
            return snap;
        }
    }

    private async Task<Snapshot> RefreshAsync()
    {
        var all = await redis.GetDatabase().HashGetAllAsync(HashKey);
        var entries = all.ToDictionary(
            h => h.Name.ToString(),
            h => JsonSerializer.Deserialize<KillSwitchEntry>(h.Value.ToString(), Json)!);
        var snap = new Snapshot(entries, DateTimeOffset.UtcNow);
        _snapshot = snap;
        return snap;
    }
}
