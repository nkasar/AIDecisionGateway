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

    /// <summary>Longest one batch of checks may take, retries included. After it, the checks fail as when OpenFGA is down.</summary>
    public double TimeoutSeconds { get; set; } = 3;

    /// <summary>How long cacheable (tier 0-1) check results are kept, in each replica's memory.</summary>
    public int CacheSeconds { get; set; } = 30;

    /// <summary>Make the store's <c>allowed_agent</c> grants match the agent manifests at startup.</summary>
    public bool SyncAgentGrants { get; set; } = true;

    /// <summary>
    /// Tenants besides the default one (P3.9), each with its own store; the settings above are the default tenant's.
    /// Calls from a tenant that has no store are denied.
    /// </summary>
    public Dictionary<string, OpenFgaTenantOptions> Tenants { get; set; } = new(StringComparer.Ordinal);

    /// <summary>The store name, seed tuples and (bootstrap off) ids of a tenant; the default tenant's are the ones above.</summary>
    public OpenFgaTenantOptions For(string tenant) => tenant == Tenancy.Default
        ? new OpenFgaTenantOptions { StoreName = StoreName, TuplesPath = TuplesPath, StoreId = StoreId, AuthorizationModelId = AuthorizationModelId }
        : Tenants.GetValueOrDefault(tenant) is { } t
            ? t with { StoreName = t.StoreName ?? $"{StoreName}-{tenant}" }
            : throw new InvalidOperationException($"Tenant {tenant} has no OpenFGA settings.");

    /// <summary>The default tenant, then the others by name.</summary>
    public IEnumerable<string> AllTenants => [Tenancy.Default, .. Tenants.Keys.Where(t => t != Tenancy.Default).Order(StringComparer.Ordinal)];
}

public sealed record OpenFgaTenantOptions
{
    /// <summary>Default: the default tenant's store name plus <c>-{tenant}</c>.</summary>
    public string? StoreName { get; init; }

    /// <summary>Seed tuples (users, groups, resources); none when unset.</summary>
    public string? TuplesPath { get; init; }

    /// <summary>Used when bootstrap is off.</summary>
    public string? StoreId { get; init; }
    public string? AuthorizationModelId { get; init; }
}

/// <summary>Store and model the PDP is pinned to. Set by the bootstrapper or from configuration.</summary>
public sealed class FgaState
{
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, FgaStore> _stores = new(StringComparer.Ordinal);

    /// <summary>The default tenant's store (what a single-tenant deployment has).</summary>
    public string? StoreId => For(Tenancy.Default)?.StoreId;
    public string? ModelId => For(Tenancy.Default)?.ModelId;
    public bool Ready => IsReady(Tenancy.Default);

    /// <summary>Each tenant's store and model (P3.9). A tenant with none is denied every check.</summary>
    public IReadOnlyDictionary<string, FgaStore> Stores => _stores;

    public FgaStore? For(string tenant) => _stores.GetValueOrDefault(tenant);
    public bool IsReady(string tenant) => _stores.ContainsKey(tenant);

    public void Set(string storeId, string modelId) => Set(Tenancy.Default, storeId, modelId);
    public void Set(string tenant, string storeId, string modelId) => _stores[tenant] = new FgaStore(storeId, modelId);
}

/// <summary>One tenant's OpenFGA store and the authorization model it is pinned to.</summary>
public sealed record FgaStore(string StoreId, string ModelId);

/// <summary>Runs all checks for one decision as a single OpenFGA BatchCheck call.</summary>
public sealed class OpenFgaAuthorizer(OpenFgaClient client, FgaState state, ILogger<OpenFgaAuthorizer> logger,
    string tenant = Tenancy.Default, Microsoft.Extensions.Options.IOptions<OpenFgaOptions>? settings = null) : IFgaAuthorizer
{
    public string Tenant => tenant;

    public IFgaAuthorizer ForTenant(string other) => other == tenant ? this : new OpenFgaAuthorizer(client, state, logger, other, settings);

    public async Task<IReadOnlyList<FgaCheckResult>> CheckAsync(
        IReadOnlyList<FgaCheck> checks, FgaConsistency consistency, CancellationToken ct = default)
    {
        if (checks.Count == 0) return [];
        if (state.For(tenant) is not { } store)
            return checks.Select(c => new FgaCheckResult(c, false, $"No OpenFGA store for tenant {tenant}")).ToList();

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
            StoreId = store.StoreId,
            AuthorizationModelId = store.ModelId,
            Consistency = consistency == FgaConsistency.HigherConsistency
                ? ConsistencyPreference.HIGHERCONSISTENCY
                : ConsistencyPreference.MINIMIZELATENCY
        };

        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(TimeSpan.FromSeconds((settings?.Value ?? new()).TimeoutSeconds));
            var response = await client.BatchCheck(request, options, limit.Token).WaitAsync(limit.Token);
            var byId = response.Result.ToDictionary(r => r.CorrelationId);
            return checks.Select((c, i) =>
            {
                if (!byId.TryGetValue(i.ToString(), out var r)) return new FgaCheckResult(c, false, "missing result");
                return r.Error is not null
                    ? new FgaCheckResult(c, false, r.Error.Message ?? "check error")
                    : new FgaCheckResult(c, r.Allowed);
            }).ToList();
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            logger.LogError(ex, "OpenFGA BatchCheck failed");
            return checks.Select(c => new FgaCheckResult(c, false, ex.GetType().Name)).ToList();
        }
    }
}
