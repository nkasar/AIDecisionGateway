using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpenFga.Sdk.Client;
using OpenFga.Sdk.Client.Model;
using OpenFga.Sdk.Model;

namespace DecisionGateway.Decision.Fga;

/// <summary>
/// Walking-skeleton helper: makes sure each tenant's OpenFGA store exists (P3.9: one per tenant), writes the
/// authorization model and seeds the relationship tuples. In production, the model ships through policy CI/CD and
/// tuples come from the registry and identity-provider sync workers.
/// </summary>
public sealed class OpenFgaBootstrapper(
    OpenFgaClient client,
    FgaState state,
    GrantSync grants,
    DecisionGateway.Abstractions.IRegistry registry,
    DecisionGateway.Abstractions.IRegistryChangeFeed feed,
    IOptions<OpenFgaOptions> options,
    IHostEnvironment env,
    ILogger<OpenFgaBootstrapper> logger) : BackgroundService
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var o = options.Value;
        if (!o.Bootstrap)
        {
            foreach (var tenant in o.AllTenants)
            {
                var t = o.For(tenant);
                if (t.StoreId is null || t.AuthorizationModelId is null)
                {
                    logger.LogError("OpenFGA bootstrap is off but tenant {Tenant} has no StoreId/AuthorizationModelId; its checks will be denied.", tenant);
                    continue;
                }
                if (o.SyncAgentGrants) await SyncGrantsWithRetryAsync(tenant, t.StoreId, t.AuthorizationModelId, stoppingToken);
                state.Set(tenant, t.StoreId, t.AuthorizationModelId);
            }
            return;
        }

        // The default tenant first: single-tenant deployments become ready exactly as before.
        foreach (var tenant in o.AllTenants)
        {
            for (var attempt = 1; !stoppingToken.IsCancellationRequested; attempt++)
            {
                try
                {
                    await BootstrapAsync(o, tenant, o.For(tenant), stoppingToken);
                    break;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    var delay = TimeSpan.FromSeconds(Math.Min(10, attempt * 2));
                    logger.LogWarning("OpenFGA bootstrap attempt {Attempt} failed ({Error}); retrying in {Delay}s",
                        attempt, ex.Message, delay.TotalSeconds);
                    await Task.Delay(delay, stoppingToken);
                }
            }
        }
    }

    private async Task<string?> OldestStoreAsync(string name, CancellationToken ct)
    {
        var stores = await client.ListStores(new ClientListStoresRequest { Name = name }, null, ct);
        return stores.Stores.Where(s => s.Name == name).OrderBy(s => s.CreatedAt).ThenBy(s => s.Id, StringComparer.Ordinal).FirstOrDefault()?.Id;
    }

    private async Task BootstrapAsync(OpenFgaOptions o, string tenant, OpenFgaTenantOptions t, CancellationToken ct)
    {
        var storeName = t.StoreName!;
        var existing = await OldestStoreAsync(storeName, ct);
        var storeId = existing;
        if (storeId is null)
        {
            // Replicas starting together may each create one (P3.7): all of them then use the oldest, and drop their own.
            var created = (await client.CreateStore(new ClientCreateStoreRequest { Name = storeName }, null, ct)).Id;
            storeId = await OldestStoreAsync(storeName, ct) ?? created;
            if (storeId != created)
            {
                logger.LogInformation("Another replica created OpenFGA store {StoreId} first; deleting {Created}", storeId, created);
                // Any options type with a store id will do; the SDK has none of its own for DeleteStore.
                try { await client.DeleteStore(new ClientReadAssertionsOptions { StoreId = created }, ct); }
                catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogWarning(ex, "Could not delete store {Created}", created); }
            }
        }

        var modelJson = await File.ReadAllTextAsync(Resolve(o.ModelPath), ct);
        var model = JsonSerializer.Deserialize<ClientWriteAuthorizationModelRequest>(modelJson)
                    ?? throw new InvalidOperationException("Empty authorization model.");
        if (model.TypeDefinitions is not { Count: > 0 })
            throw new InvalidOperationException("Authorization model has no type definitions.");

        var written = await client.WriteAuthorizationModel(model, new ClientWriteOptions { StoreId = storeId }, ct);
        var modelId = written.AuthorizationModelId;

        var tuples = t.TuplesPath is null ? []
            : JsonSerializer.Deserialize<List<SeedTuple>>(await File.ReadAllTextAsync(Resolve(t.TuplesPath), ct), Json) ?? [];
        // Seed consents belong to the users once written: a user may have revoked one since, so they are only seeded
        // while the store has no consent at all (a new store, or one from before P2.6), never again on restart.
        if (existing is not null && await HasConsentsAsync(storeId, ct))
            tuples = tuples.Where(t => !t.Object.StartsWith(FgaConsentStore.ObjectType + ":", StringComparison.Ordinal)).ToList();
        if (tuples.Count > 0)
        {
            var writes = tuples.Select(t => new ClientTupleKey
            {
                User = t.User,
                Relation = t.Relation,
                Object = t.Object,
                Condition = t.Condition is null ? null : new RelationshipCondition { Name = t.Condition.Name, Context = t.Condition.Context }
            }).ToList();

            var result = await client.Write(new ClientWriteRequest { Writes = writes }, new ClientWriteOptions
            {
                StoreId = storeId,
                AuthorizationModelId = modelId,
                Conflict = new ConflictOptions { OnDuplicateWrites = OnDuplicateWrites.Ignore },
                Transaction = new TransactionOptions { Disable = true, MaxPerChunk = 50 }
            }, ct);

            var failures = result.Writes.Where(w => w.Status == ClientWriteStatus.FAILURE).ToList();
            foreach (var f in failures)
                logger.LogWarning("Seed tuple failed: {User} {Relation} {Object}: {Error}",
                    f.TupleKey.User, f.TupleKey.Relation, f.TupleKey.Object, f.Error?.Message);
        }

        if (o.SyncAgentGrants)
        {
            await WaitForRegistryAsync(ct);
            await grants.SyncAsync(storeId, modelId, await registry.ForTenant(tenant).ListAgentsAsync(ct), ct);
        }

        state.Set(tenant, storeId, modelId);
        logger.LogInformation("OpenFGA ready for tenant {Tenant}: store {StoreId}, model {ModelId}, {Count} seed tuples", tenant, storeId, modelId, tuples.Count);
    }

    private async Task SyncGrantsWithRetryAsync(string tenant, string storeId, string modelId, CancellationToken ct)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                await WaitForRegistryAsync(ct);
                await grants.SyncAsync(storeId, modelId, await registry.ForTenant(tenant).ListAgentsAsync(ct), ct);
                return;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning("Agent grant sync attempt {Attempt} failed ({Error})", attempt, ex.Message);
                await Task.Delay(TimeSpan.FromSeconds(Math.Min(10, attempt * 2)), ct);
            }
        }
    }

    /// <summary>
    /// A live registry that has not loaded yet lists no agents; syncing then would delete every grant. Wait for it
    /// (lookups fail closed meanwhile, so nothing is allowed that should not be).
    /// </summary>
    private async Task WaitForRegistryAsync(CancellationToken ct)
    {
        for (var waited = 0; !feed.IsLoaded; waited++)
        {
            if (waited % 15 == 0) logger.LogInformation("Waiting for the registry snapshot before syncing agent grants");
            await Task.Delay(TimeSpan.FromSeconds(1), ct);
        }
    }

    private string Resolve(string path) => Path.IsPathRooted(path) ? path
            : File.Exists(Path.Combine(env.ContentRootPath, path)) ? Path.Combine(env.ContentRootPath, path)
            : Path.Combine(AppContext.BaseDirectory, path);

    private async Task<bool> HasConsentsAsync(string storeId, CancellationToken ct)
    {
        string? token = null;
        do
        {
            var page = await client.Read(null, new ClientReadOptions { StoreId = storeId, PageSize = 100, ContinuationToken = token }, ct);
            if (page.Tuples.Any(t => t.Key.Object.StartsWith(FgaConsentStore.ObjectType + ":", StringComparison.Ordinal))) return true;
            token = string.IsNullOrEmpty(page.ContinuationToken) ? null : page.ContinuationToken;
        } while (token is not null);
        return false;
    }

    private sealed record SeedTuple(string User, string Relation, string Object, SeedCondition? Condition);
    private sealed record SeedCondition(string Name, Dictionary<string, object>? Context);
}
