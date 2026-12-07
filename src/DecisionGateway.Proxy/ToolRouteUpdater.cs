using DecisionGateway.Abstractions;
using Yarp.ReverseProxy.Configuration;

namespace DecisionGateway.Proxy;

/// <summary>
/// Rebuilds the proxy's routes from the registry at startup and whenever it changes: a tool that is approved,
/// suspended or retired gains or loses its route within one registry poll, without a restart.
/// </summary>
public sealed class ToolRouteUpdater(
    IRegistry registry, IRegistryChangeFeed feed, InMemoryConfigProvider routes, IConfiguration configuration, ILogger<ToolRouteUpdater> logger)
    : BackgroundService
{
    private readonly SemaphoreSlim _gate = new(1, 1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        feed.Changed += revision => _ = RebuildAsync(stoppingToken);
        await RebuildAsync(stoppingToken);
    }

    public async Task RebuildAsync(CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            var (r, c, skipped) = ToolRoutes.Build(await registry.ListToolsAsync(ct), configuration.GetSection("Proxy:Clusters"));
            routes.Update(r, c);
            foreach (var s in skipped) logger.LogWarning("No route for {Tool}: its cluster is not configured on this proxy", s);
            logger.LogInformation("Routes rebuilt from registry revision {Revision}: {Count} HTTP tools", feed.Revision, r.Count);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogError(ex, "Could not rebuild routes; keeping the previous ones");
        }
        finally { _gate.Release(); }
    }
}
