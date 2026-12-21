using DecisionGateway.Abstractions;
using Microsoft.Extensions.Logging;
using OpenFga.Sdk.Client;
using OpenFga.Sdk.Client.Model;

namespace DecisionGateway.Decision.Fga;

/// <summary>
/// Keeps the agent-side tool grants in OpenFGA (<c>agent:x allowed_agent tool:y</c>) and the delegation rules
/// (<c>agent:b can_delegate_to agent:a</c>, P3.5) equal to the agent manifests. The manifests own those slices of the
/// store: tuples they list are written, any other such tuple is deleted, so a grant removed in review is revoked on the
/// next deploy.
/// </summary>
public sealed class GrantSync(OpenFgaClient client, ILogger<GrantSync> logger)
{
    public const string Relation = "allowed_agent";
    public const string DelegationRelation = "can_delegate_to";

    /// <summary>One tuple the manifests own: a tool grant, or a delegation rule.</summary>
    public sealed record Grant(string User, string Relation, string Object)
    {
        /// <summary><c>agent:x allowed_agent tool:y</c>.</summary>
        public Grant(string agent, string tool) : this($"agent:{agent}", GrantSync.Relation, $"tool:{tool}") { }

        /// <summary><c>agent:b can_delegate_to agent:a</c>: <paramref name="asker"/> may ask <paramref name="delegate"/> to act for it.</summary>
        public static Grant Delegation(string asker, string @delegate) => new($"agent:{@delegate}", DelegationRelation, $"agent:{asker}");

        /// <summary>The agent whose manifest asks for it: the grantee of a tool, the asker of a delegation.</summary>
        public string Agent => (Relation == DelegationRelation ? Object : User)["agent:".Length..];
    }

    /// <summary>Grants and delegation rules the manifests ask for. Agents that aren't Approved get none.</summary>
    public static HashSet<Grant> Desired(IEnumerable<AgentDescriptor> agents) => agents
        .Where(a => a.Status == LifecycleStatus.Approved)
        .SelectMany(a => a.Tools.Select(t => new Grant(a.Id, t))
            .Concat(a.DelegatesTo.Select(d => Grant.Delegation(a.Id, d))))
        .ToHashSet();

    public static (List<Grant> Add, List<Grant> Remove) Diff(IReadOnlySet<Grant> desired, IReadOnlySet<Grant> current) =>
        (desired.Except(current).OrderBy(g => g.User).ThenBy(g => g.Object).ToList(),
         current.Except(desired).OrderBy(g => g.User).ThenBy(g => g.Object).ToList());

    public async Task<(int Added, int Removed)> SyncAsync(string storeId, string modelId, IEnumerable<AgentDescriptor> agents, CancellationToken ct)
    {
        var current = await ReadCurrentAsync(storeId, ct);
        var (add, remove) = Diff(Desired(agents), current);
        if (add.Count == 0 && remove.Count == 0)
        {
            logger.LogInformation("Agent grants in sync ({Count} grants)", current.Count);
            return (0, 0);
        }

        var result = await client.Write(new ClientWriteRequest
        {
            Writes = add.Select(g => new ClientTupleKey { User = g.User, Relation = g.Relation, Object = g.Object }).ToList(),
            Deletes = remove.Select(g => new ClientTupleKeyWithoutCondition { User = g.User, Relation = g.Relation, Object = g.Object }).ToList()
        }, new ClientWriteOptions
        {
            StoreId = storeId,
            AuthorizationModelId = modelId,
            Transaction = new TransactionOptions { Disable = true, MaxPerChunk = 50 }
        }, ct);

        var failed = result.Writes.Count(w => w.Status == ClientWriteStatus.FAILURE)
                     + result.Deletes.Count(d => d.Status == ClientWriteStatus.FAILURE);
        if (failed > 0) throw new InvalidOperationException($"{failed} agent grant change(s) failed.");
        foreach (var g in add) logger.LogInformation("Granted {User} {Relation} {Object}", g.User, g.Relation, g.Object);
        foreach (var g in remove) logger.LogWarning("Revoked {User} {Relation} {Object} (not in the agent manifest)", g.User, g.Relation, g.Object);
        return (add.Count, remove.Count);
    }

    private async Task<HashSet<Grant>> ReadCurrentAsync(string storeId, CancellationToken ct)
    {
        var grants = new HashSet<Grant>();
        string? token = null;
        do
        {
            // OpenFGA can't filter by type and relation alone (it needs an object id or a user), so read every
            // tuple and filter here. That also finds grants added by hand for agents no manifest knows.
            var page = await client.Read(null,
                new ClientReadOptions { StoreId = storeId, PageSize = 100, ContinuationToken = token }, ct);
            foreach (var t in page.Tuples)
            {
                if (!t.Key.User.StartsWith("agent:", StringComparison.Ordinal)) continue;
                if ((t.Key.Relation == Relation && t.Key.Object.StartsWith("tool:", StringComparison.Ordinal))
                    || (t.Key.Relation == DelegationRelation && t.Key.Object.StartsWith("agent:", StringComparison.Ordinal)))
                    grants.Add(new Grant(t.Key.User, t.Key.Relation, t.Key.Object));
            }
            token = string.IsNullOrEmpty(page.ContinuationToken) ? null : page.ContinuationToken;
        } while (token is not null);
        return grants;
    }
}
