using DecisionGateway.Abstractions;
using Microsoft.Extensions.Logging;
using OpenFga.Sdk.Client;
using OpenFga.Sdk.Client.Model;

namespace DecisionGateway.Decision.Fga;

/// <summary>
/// Keeps the agent-side tool grants in OpenFGA (<c>agent:x allowed_agent tool:y</c>) equal to the agent
/// manifests. The manifests own that slice of the store: grants they list are written, any other
/// <c>allowed_agent</c> tuple is deleted, so a grant removed in review is revoked on the next deploy.
/// </summary>
public sealed class GrantSync(OpenFgaClient client, ILogger<GrantSync> logger)
{
    public const string Relation = "allowed_agent";

    public sealed record Grant(string Agent, string Tool)
    {
        public string User => $"agent:{Agent}";
        public string Object => $"tool:{Tool}";
    }

    /// <summary>Grants the manifests ask for. Agents that aren't Approved get none.</summary>
    public static HashSet<Grant> Desired(IEnumerable<AgentDescriptor> agents) => agents
        .Where(a => a.Status == LifecycleStatus.Approved)
        .SelectMany(a => a.Tools.Select(t => new Grant(a.Id, t)))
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
            Writes = add.Select(g => new ClientTupleKey { User = g.User, Relation = Relation, Object = g.Object }).ToList(),
            Deletes = remove.Select(g => new ClientTupleKeyWithoutCondition { User = g.User, Relation = Relation, Object = g.Object }).ToList()
        }, new ClientWriteOptions
        {
            StoreId = storeId,
            AuthorizationModelId = modelId,
            Transaction = new TransactionOptions { Disable = true, MaxPerChunk = 50 }
        }, ct);

        var failed = result.Writes.Count(w => w.Status == ClientWriteStatus.FAILURE)
                     + result.Deletes.Count(d => d.Status == ClientWriteStatus.FAILURE);
        if (failed > 0) throw new InvalidOperationException($"{failed} agent grant change(s) failed.");
        foreach (var g in add) logger.LogInformation("Granted {Agent} -> {Tool}", g.User, g.Object);
        foreach (var g in remove) logger.LogWarning("Revoked {Agent} -> {Tool} (not in the agent manifest)", g.User, g.Object);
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
                if (t.Key.Relation == Relation && t.Key.User.StartsWith("agent:", StringComparison.Ordinal) && t.Key.Object.StartsWith("tool:", StringComparison.Ordinal))
                    grants.Add(new Grant(t.Key.User["agent:".Length..], t.Key.Object["tool:".Length..]));
            }
            token = string.IsNullOrEmpty(page.ContinuationToken) ? null : page.ContinuationToken;
        } while (token is not null);
        return grants;
    }
}
