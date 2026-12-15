using DecisionGateway.Abstractions;
using Microsoft.Extensions.Logging;
using OpenFga.Sdk.Client;
using OpenFga.Sdk.Client.Model;
using OpenFga.Sdk.Model;

namespace DecisionGateway.Decision.Fga;

public sealed class OpenFgaOptions
{
    public const string Section = "Gateway:OpenFga";

    /// <summary>OpenFGA HTTP API, e.g. http://openfga:8080.</summary>
    public string ApiUrl { get; set; } = "http://localhost:8080";

    /// <summary>When true, create the store, write the model and seed tuples at startup (dev / walking skeleton).</summary>
    public bool Bootstrap { get; set; } = true;
    public string StoreName { get; set; } = "decision-gateway";
    public string ModelPath { get; set; } = "policies/fga/model.json";
    public string TuplesPath { get; set; } = "policies/fga/tuples.json";

    /// <summary>Used when <see cref="Bootstrap"/> is false.</summary>
    public string? StoreId { get; set; }
    public string? AuthorizationModelId { get; set; }

    /// <summary>How long cacheable (tier 0-1) check results are kept.</summary>
    public int CacheSeconds { get; set; } = 30;

    /// <summary>
    /// After a registry change, flush the check cache again this many seconds later, for answers other replicas fetched
    /// before the change and stored after the first flush.
    /// </summary>
    public int SecondFlushSeconds { get; set; } = 3;

    /// <summary>Make the store's <c>allowed_agent</c> grants match the agent manifests at startup.</summary>
    public bool SyncAgentGrants { get; set; } = true;
}

/// <summary>Store and model the PDP is pinned to. Set by the bootstrapper or from configuration.</summary>
public sealed class FgaState
{
    private volatile string? _storeId;
    private volatile string? _modelId;

    public string? StoreId => _storeId;
    public string? ModelId => _modelId;
    public bool Ready => _storeId is not null && _modelId is not null;

    public void Set(string storeId, string modelId) { _storeId = storeId; _modelId = modelId; }
}

/// <summary>Runs all checks for one decision as a single OpenFGA BatchCheck call.</summary>
public sealed class OpenFgaAuthorizer(OpenFgaClient client, FgaState state, ILogger<OpenFgaAuthorizer> logger) : IFgaAuthorizer
{
    public async Task<IReadOnlyList<FgaCheckResult>> CheckAsync(
        IReadOnlyList<FgaCheck> checks, FgaConsistency consistency, CancellationToken ct = default)
    {
        if (checks.Count == 0) return [];
        if (!state.Ready) return checks.Select(c => new FgaCheckResult(c, false, "FGA store not ready")).ToList();

        var request = new ClientBatchCheckRequest
        {
            Checks = checks.Select((c, i) => new ClientBatchCheckItem
            {
                User = c.User,
                Relation = c.Relation,
                Object = c.Object,
                Context = c.Context,
                ContextualTuples = c.ContextualTuples is { Count: > 0 } extra
                    ? new ContextualTupleKeys { TupleKeys = extra.Select(t => new TupleKey { User = t.User, Relation = t.Relation, Object = t.Object }).ToList() }
                    : null,
                CorrelationId = i.ToString()
            }).ToList()
        };
        var options = new ClientBatchCheckOptions
        {
            StoreId = state.StoreId,
            AuthorizationModelId = state.ModelId,
            Consistency = consistency == FgaConsistency.HigherConsistency
                ? ConsistencyPreference.HIGHERCONSISTENCY
                : ConsistencyPreference.MINIMIZELATENCY
        };

        try
        {
            var response = await client.BatchCheck(request, options, ct);
            var byId = response.Result.ToDictionary(r => r.CorrelationId);
            return checks.Select((c, i) =>
            {
                if (!byId.TryGetValue(i.ToString(), out var r)) return new FgaCheckResult(c, false, "missing result");
                return r.Error is not null
                    ? new FgaCheckResult(c, false, r.Error.Message ?? "check error")
                    : new FgaCheckResult(c, r.Allowed);
            }).ToList();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogError(ex, "OpenFGA BatchCheck failed");
            return checks.Select(c => new FgaCheckResult(c, false, ex.GetType().Name)).ToList();
        }
    }
}
