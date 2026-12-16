using System.Collections.Frozen;
using DecisionGateway.Abstractions;

namespace DecisionGateway.Registry.Client;

/// <summary>
/// An immutable, lock-free view of one registry snapshot, by tenant (P3.9). Entries that name no tenant (manifest
/// files, snapshots from before P3.9) belong to <see cref="Tenancy.Default"/>.
/// </summary>
internal sealed class SnapshotIndex
{
    public static readonly SnapshotIndex Empty = new("", [], []);

    private readonly FrozenDictionary<string, TenantIndex> _tenants;

    public SnapshotIndex(string revision, IEnumerable<AgentDescriptor> agents, IEnumerable<ToolDescriptor> tools, IEnumerable<DomainList>? domainLists = null)
    {
        Revision = revision;
        static string Of(string? t) => t ?? Tenancy.Default;
        var a = agents.ToLookup(x => Of(x.Tenant));
        var t = tools.ToLookup(x => Of(x.Tenant));
        var l = (domainLists ?? []).ToLookup(x => Of(x.Tenant));
        _tenants = a.Select(g => g.Key).Concat(t.Select(g => g.Key)).Concat(l.Select(g => g.Key)).Distinct(StringComparer.Ordinal)
            .ToFrozenDictionary(k => k, k => new TenantIndex(a[k], t[k], l[k]), StringComparer.Ordinal);
    }

    public string Revision { get; }

    /// <summary>One tenant's registry; empty for a tenant the snapshot does not hold.</summary>
    public TenantIndex For(string tenant) => _tenants.GetValueOrDefault(tenant, TenantIndex.Empty);
}

internal sealed class TenantIndex
{
    public static readonly TenantIndex Empty = new([], [], []);

    public TenantIndex(IEnumerable<AgentDescriptor> agents, IEnumerable<ToolDescriptor> tools, IEnumerable<DomainList> domainLists)
    {
        DomainLists = domainLists.ToFrozenDictionary(l => l.Name, StringComparer.Ordinal);
        Agents = agents.ToFrozenDictionary(a => a.Id, StringComparer.Ordinal);
        Tools = tools.ToFrozenDictionary(t => t.Id, StringComparer.Ordinal);
        AgentList = Agents.Values.OrderBy(a => a.Id, StringComparer.Ordinal).ToList();
        ToolList = Tools.Values.OrderBy(t => t.Id, StringComparer.Ordinal).ToList();
    }

    public FrozenDictionary<string, AgentDescriptor> Agents { get; }
    public FrozenDictionary<string, ToolDescriptor> Tools { get; }
    public IReadOnlyList<AgentDescriptor> AgentList { get; }
    public IReadOnlyList<ToolDescriptor> ToolList { get; }
    public FrozenDictionary<string, DomainList> DomainLists { get; }
}

/// <summary>One tenant's view of a registry whose snapshot spans tenants (P3.9).</summary>
internal sealed class TenantRegistry(Func<CancellationToken, ValueTask<SnapshotIndex>> index, string tenant) : IRegistry
{
    public IRegistry ForTenant(string other) => other == tenant ? this : new TenantRegistry(index, other);

    public async ValueTask<AgentDescriptor?> GetAgentAsync(string agentId, CancellationToken ct = default) =>
        (await index(ct)).For(tenant).Agents.GetValueOrDefault(agentId);

    public async ValueTask<ToolDescriptor?> GetToolAsync(string toolId, CancellationToken ct = default) =>
        (await index(ct)).For(tenant).Tools.GetValueOrDefault(toolId);

    public async ValueTask<IReadOnlyList<AgentDescriptor>> ListAgentsAsync(CancellationToken ct = default) => (await index(ct)).For(tenant).AgentList;

    public async ValueTask<IReadOnlyList<ToolDescriptor>> ListToolsAsync(CancellationToken ct = default) => (await index(ct)).For(tenant).ToolList;

    public async ValueTask<DomainList?> GetDomainListAsync(string name, CancellationToken ct = default) =>
        (await index(ct)).For(tenant).DomainLists.GetValueOrDefault(name);
}
