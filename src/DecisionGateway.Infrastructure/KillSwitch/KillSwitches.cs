using System.Collections.Concurrent;
using DecisionGateway.Abstractions;

namespace DecisionGateway.Infrastructure.KillSwitch;

public sealed class KillSwitchOptions
{
    public const string Section = "Gateway:KillSwitch";

    /// <summary>How long a node may reuse what it last read from the shared stores (<see cref="SharedKillSwitch"/>).</summary>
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
