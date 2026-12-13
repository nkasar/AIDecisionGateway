using System.Collections.Frozen;
using DecisionGateway.Abstractions;

namespace DecisionGateway.Registry.Client;

/// <summary>An immutable, lock-free view of one registry snapshot.</summary>
internal sealed class SnapshotIndex
{
    public static readonly SnapshotIndex Empty = new("", [], []);

    public SnapshotIndex(string revision, IEnumerable<AgentDescriptor> agents, IEnumerable<ToolDescriptor> tools, IEnumerable<DomainList>? domainLists = null)
    {
        DomainLists = (domainLists ?? []).ToFrozenDictionary(l => l.Name, StringComparer.Ordinal);
        Revision = revision;
        Agents = agents.ToFrozenDictionary(a => a.Id, StringComparer.Ordinal);
        Tools = tools.ToFrozenDictionary(t => t.Id, StringComparer.Ordinal);
        AgentList = Agents.Values.OrderBy(a => a.Id, StringComparer.Ordinal).ToList();
        ToolList = Tools.Values.OrderBy(t => t.Id, StringComparer.Ordinal).ToList();
    }

    public string Revision { get; }
    public FrozenDictionary<string, AgentDescriptor> Agents { get; }
    public FrozenDictionary<string, ToolDescriptor> Tools { get; }
    public IReadOnlyList<AgentDescriptor> AgentList { get; }
    public IReadOnlyList<ToolDescriptor> ToolList { get; }
    public FrozenDictionary<string, DomainList> DomainLists { get; }
}
