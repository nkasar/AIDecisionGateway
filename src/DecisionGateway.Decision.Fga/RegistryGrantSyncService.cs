using System.Threading.Channels;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Caching.Hybrid;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Decision.Fga;

/// <summary>
/// Keeps OpenFGA's <c>allowed_agent</c> tuples in step with a live registry: on every registry change, re-sync the
/// grants (add new, delete revoked) and drop cached FGA answers so a revoked grant stops working at once rather
/// than when its cache entry expires. Changes arriving during a sync are coalesced into one more sync.
/// </summary>
public sealed class RegistryGrantSyncService(
    IRegistryChangeFeed feed,
    IRegistry registry,
    GrantSync grants,
    FgaState state,
    HybridCache cache,
    IOptions<OpenFgaOptions> options,
    ILogger<RegistryGrantSyncService> logger) : BackgroundService
{
    private readonly Channel<string> _changes = Channel.CreateBounded<string>(new BoundedChannelOptions(1) { FullMode = BoundedChannelFullMode.DropOldest });

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!options.Value.SyncAgentGrants) return;
        feed.Changed += revision => _changes.Writer.TryWrite(revision);
        await foreach (var revision in _changes.Reader.ReadAllAsync(stoppingToken))
        {
            while (!state.Ready) await Task.Delay(TimeSpan.FromSeconds(1), stoppingToken);
            for (var attempt = 1; ; attempt++)
            {
                try
                {
                    var (added, removed) = await grants.SyncAsync(state.StoreId!, state.ModelId!, await registry.ListAgentsAsync(stoppingToken), stoppingToken);
                    await cache.RemoveByTagAsync(CachingFgaAuthorizer.CacheTag, stoppingToken);
                    logger.LogInformation("Registry revision {Revision}: agent grants synced (+{Added} -{Removed}), FGA cache flushed", revision, added, removed);
                    break;
                }
                catch (Exception ex) when (ex is not OperationCanceledException && attempt < 5)
                {
                    logger.LogWarning("Grant sync for registry revision {Revision} failed ({Error}); retrying", revision, ex.Message);
                    await Task.Delay(TimeSpan.FromSeconds(attempt * 2), stoppingToken);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogError(ex, "Grant sync for registry revision {Revision} failed; will retry on the next change", revision);
                    break;
                }
            }
        }
    }
}
