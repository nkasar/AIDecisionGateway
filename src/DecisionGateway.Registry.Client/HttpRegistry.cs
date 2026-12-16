using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Registry.Client;

/// <summary>
/// The live registry: a snapshot of the registry service, refreshed by polling <c>GET /v1/snapshot</c> with
/// <c>If-None-Match</c> (an unchanged registry costs one 304). Lookups read an immutable in-memory index, so
/// they never wait on the network once the first snapshot is in.
/// <para>
/// Fail static: when the registry service is unreachable the last good snapshot stays in use (health reports
/// Degraded). Before the first snapshot has loaded every lookup finds nothing, so agents and tools are
/// treated as unregistered and refused (fail closed).
/// </para>
/// </summary>
public sealed class HttpRegistry(
    IHttpClientFactory httpFactory,
    IRegistryTokenSource tokens,
    IOptions<RegistryOptions> options,
    TimeProvider clock,
    ILogger<HttpRegistry> logger) : IRegistry, IRegistryChangeFeed, IHealthCheck
{
    public const string HttpClientName = "registry";
    private readonly SemaphoreSlim _refreshGate = new(1, 1);
    private volatile SnapshotIndex _index = SnapshotIndex.Empty;
    private volatile bool _loaded;
    private DateTimeOffset _lastSuccess, _lastAttempt;
    private string? _lastError;

    public string Revision => _index.Revision;
    public bool IsLoaded => _loaded;
    public event Action<string>? Changed;

    private TenantRegistry? _default;
    private TenantRegistry Default => _default ??= new TenantRegistry(IndexAsync, Tenancy.Default);

    /// <summary>One tenant's registry (P3.9). The methods below are the default tenant's.</summary>
    public IRegistry ForTenant(string tenant) => Default.ForTenant(tenant);

    public ValueTask<AgentDescriptor?> GetAgentAsync(string agentId, CancellationToken ct = default) => Default.GetAgentAsync(agentId, ct);

    public ValueTask<ToolDescriptor?> GetToolAsync(string toolId, CancellationToken ct = default) => Default.GetToolAsync(toolId, ct);

    public ValueTask<IReadOnlyList<AgentDescriptor>> ListAgentsAsync(CancellationToken ct = default) => Default.ListAgentsAsync(ct);

    public ValueTask<IReadOnlyList<ToolDescriptor>> ListToolsAsync(CancellationToken ct = default) => Default.ListToolsAsync(ct);

    public ValueTask<DomainList?> GetDomainListAsync(string name, CancellationToken ct = default) => Default.GetDomainListAsync(name, ct);

    private async ValueTask<SnapshotIndex> IndexAsync(CancellationToken ct)
    {
        if (_loaded) return _index;
        if (_refreshGate.CurrentCount == 0)
        {
            // A first fetch is in flight (the poller's, at startup): wait for it rather than answer from an empty index.
            await _refreshGate.WaitAsync(ct);
            _refreshGate.Release();
            return _index;
        }
        if (clock.GetUtcNow() - _lastAttempt < TimeSpan.FromSeconds(1)) return _index;
        // Not loaded yet (startup, or the registry was down from the start): try now, at most once a second.
        try { await RefreshAsync(ct); } catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested) { }
        return _index;
    }

    /// <summary>Fetches the snapshot if it changed. Returns true when a new snapshot was loaded.</summary>
    /// <summary>True when the last answer said the registry can hold requests (<c>Registry-Wait</c>).</summary>
    public bool ServerWaits { get; private set; }

    /// <summary>
    /// Waits up to <paramref name="waitSeconds"/> for the next change (long polling, P3.7) and applies it. The request
    /// is made outside the refresh lock, so lookups and <see cref="RefreshAsync"/> aren't held up by it.
    /// </summary>
    public async Task<bool> WaitForChangeAsync(int waitSeconds, CancellationToken ct)
    {
        if (!_loaded) return await RefreshAsync(ct);
        for (var attempt = 1; ; attempt++)
        {
            var known = _index.Revision;
            using var req = new HttpRequestMessage(HttpMethod.Get, options.Value.Url.TrimEnd('/') + "/v1/snapshot?wait=" + waitSeconds);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await tokens.GetTokenAsync(ct));
            req.Headers.TryAddWithoutValidation("If-None-Match", Quote(known));
            try
            {
                using var resp = await httpFactory.CreateClient(HttpClientName).SendAsync(req, ct);
                ServerWaits = resp.Headers.Contains("Registry-Wait");
                if (resp.StatusCode == HttpStatusCode.Unauthorized && attempt == 1) { tokens.Invalidate(); continue; }
                if (resp.StatusCode == HttpStatusCode.NotModified) { Succeeded(); return false; }
                if (!resp.IsSuccessStatusCode) throw new HttpRequestException($"Registry service returned {(int)resp.StatusCode}.");
                var snapshot = await resp.Content.ReadFromJsonAsync<RegistrySnapshot>(JsonFileRegistry.Json, ct)
                               ?? throw new HttpRequestException("Registry service returned an empty snapshot.");
                await _refreshGate.WaitAsync(ct);
                try { return Apply(snapshot); }
                finally { _refreshGate.Release(); }
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                _lastError = ex.Message;
                throw;
            }
        }
    }

    private bool Apply(RegistrySnapshot snapshot)
    {
        var previous = _index.Revision;
        _index = new SnapshotIndex(snapshot.Revision, snapshot.Agents, snapshot.Tools, snapshot.DomainLists);
        _loaded = true;
        Succeeded();
        if (previous == snapshot.Revision) return false;
        logger.LogInformation("Registry snapshot {Revision} loaded: {Agents} agents, {Tools} tools",
            snapshot.Revision, snapshot.Agents.Count, snapshot.Tools.Count);
        Raise(snapshot.Revision);
        return true;
    }

    public async Task<bool> RefreshAsync(CancellationToken ct)
    {
        await _refreshGate.WaitAsync(ct);
        _lastAttempt = clock.GetUtcNow();
        try
        {
            for (var attempt = 1; ; attempt++)
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, options.Value.Url.TrimEnd('/') + "/v1/snapshot");
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await tokens.GetTokenAsync(ct));
                if (_loaded) req.Headers.TryAddWithoutValidation("If-None-Match", Quote(_index.Revision));
                using var resp = await httpFactory.CreateClient(HttpClientName).SendAsync(req, ct);

                if (resp.StatusCode == HttpStatusCode.Unauthorized && attempt == 1) { tokens.Invalidate(); continue; }
                if (resp.StatusCode == HttpStatusCode.NotModified) { Succeeded(); return false; }
                if (!resp.IsSuccessStatusCode) throw new HttpRequestException($"Registry service returned {(int)resp.StatusCode}.");

                ServerWaits = resp.Headers.Contains("Registry-Wait");
                var snapshot = await resp.Content.ReadFromJsonAsync<RegistrySnapshot>(JsonFileRegistry.Json, ct)
                               ?? throw new HttpRequestException("Registry service returned an empty snapshot.");
                return Apply(snapshot);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            _lastError = ex.Message;
            throw;
        }
        finally { _refreshGate.Release(); }
    }

    private void Succeeded()
    {
        _lastSuccess = clock.GetUtcNow();
        _lastError = null;
    }

    private void Raise(string revision)
    {
        foreach (var handler in Changed?.GetInvocationList() ?? [])
        {
            try { ((Action<string>)handler)(revision); }
            catch (Exception ex) { logger.LogError(ex, "Registry change handler failed"); }
        }
    }

    private static string Quote(string etag) => etag.StartsWith('"') ? etag : $"\"{etag}\"";

    public Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken ct = default)
    {
        if (!_loaded) return Task.FromResult(HealthCheckResult.Unhealthy($"No registry snapshot loaded yet ({_lastError ?? "starting"})."));
        var data = new Dictionary<string, object> { ["revision"] = Revision, ["lastSuccess"] = _lastSuccess };
        return Task.FromResult(_lastError is null
            ? HealthCheckResult.Healthy("Registry snapshot is current.", data)
            : HealthCheckResult.Degraded($"Serving the last good snapshot: {_lastError}", data: data));
    }
}

/// <summary>Polls the registry service. Backs off while it is unreachable.</summary>
public sealed class HttpRegistryPoller(HttpRegistry registry, IOptions<RegistryOptions> options, ILogger<HttpRegistryPoller> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var interval = TimeSpan.FromSeconds(Math.Max(0.2, options.Value.PollSeconds));
        var failures = 0;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                // Long polling (P3.7) once loaded and the registry supports it; otherwise a plain conditional request.
                var waits = options.Value.WaitSeconds > 0 && registry.IsLoaded && registry.ServerWaits;
                if (waits) await registry.WaitForChangeAsync(options.Value.WaitSeconds, stoppingToken);
                else await registry.RefreshAsync(stoppingToken);
                if (failures > 0) logger.LogInformation("Registry service reachable again");
                failures = 0;
                if (waits && registry.ServerWaits) continue;   // ask again at once: the registry holds the request
            }
            catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
            {
                if (failures++ == 0 || failures % 30 == 0)
                    logger.LogWarning("Registry refresh failed ({Error}); {State}", ex.Message,
                        registry.IsLoaded ? $"keeping snapshot {registry.Revision}" : "no snapshot yet, refusing all agents and tools");
            }
            try
            {
                var delay = failures == 0 ? interval : TimeSpan.FromSeconds(Math.Min(10, interval.TotalSeconds * Math.Pow(2, Math.Min(failures, 4))));
                await Task.Delay(delay, stoppingToken);
            }
            catch (OperationCanceledException) { }
        }
    }
}
