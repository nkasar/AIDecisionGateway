using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.Enforcement.Core;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace DecisionGateway.McpProxy;

public sealed class McpProxyOptions
{
    public const string Section = "McpProxy";

    /// <summary>Upstream MCP server name to its endpoint, e.g. <c>payments-mcp</c> to <c>http://payments-mcp:8080/mcp</c>.</summary>
    public Dictionary<string, string> Servers { get; set; } = new();

    /// <summary>How long a fetched upstream catalogue is reused before it is read (and re-verified) again.</summary>
    public int CatalogSeconds { get; set; } = 60;

    /// <summary>How long a tool may take to answer a call. The call isn't sent again: it may have been carried out.</summary>
    public int CallSeconds { get; set; } = 60;

    /// <summary>Public URL of this proxy's MCP endpoint, for RFC 9728 metadata.</summary>
    public string? PublicResource { get; set; }

    /// <summary>Issuer identifier of the authorization server agents get tokens from (the Gateway STS).</summary>
    public string AuthorizationServer { get; set; } = "https://sts.decision-gateway.local";
}

public static class UpstreamClients
{
    /// <summary>Reads what a server offers; tried again on failure.</summary>
    public const string Catalog = "upstream-mcp";
    /// <summary>Calls tools; sends everything once.</summary>
    public const string Calls = "upstream-mcp-calls";

    public static IServiceCollection AddUpstreamClients(this IServiceCollection services)
    {
        services.AddHttpClient(Catalog);
        // No retries: a tool that answers slowly, or fails after doing its work, would do it twice. The agent decides
        // whether to call again. McpProxyOptions.CallSeconds keeps the time.
#pragma warning disable EXTEXP0001 // RemoveAllResilienceHandlers
        services.AddHttpClient(Calls, c => c.Timeout = Timeout.InfiniteTimeSpan).RemoveAllResilienceHandlers();
#pragma warning restore EXTEXP0001
        return services;
    }
}

public enum PinStatus { Verified, Mismatch, Unpinned, Missing, Unreachable }

/// <summary>One registry tool as its upstream server advertises it right now.</summary>
public sealed record CatalogEntry(ToolDescriptor Tool, PinStatus Status, string? CurrentPin, Tool? Upstream, string? Error)
{
    public bool Offered => Status == PinStatus.Verified;
}

/// <summary>
/// Reads each upstream MCP server's tools with a discovery token and checks them against the pins in the
/// tool registry. Only registered tools whose name, description and schema still match their pin are offered:
/// a server cannot add tools, and a changed description (tool poisoning, "rug pull") takes the tool offline
/// until someone reviews it and updates the pin.
/// </summary>
public sealed class UpstreamCatalog(
    IRegistry registry,
    IRegistryChangeFeed feed,
    ToolTokenClient tokens,
    Microsoft.Extensions.Options.IOptions<McpProxyOptions> options,
    IHttpClientFactory httpFactory,
    TimeProvider clock,
    ILoggerFactory loggers)
{
    private readonly ILogger _logger = loggers.CreateLogger<UpstreamCatalog>();
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, (IReadOnlyDictionary<string, CatalogEntry> Entries, DateTimeOffset At, string Revision)> _snapshots =
        new(StringComparer.Ordinal);

    public TimeSpan CallLimit => TimeSpan.FromSeconds(options.Value.CallSeconds);

    public Task<IReadOnlyDictionary<string, CatalogEntry>> GetAsync(CancellationToken ct) => GetAsync(Tenancy.Default, ct);

    /// <summary>One tenant's catalog (P3.9): its registered MCP tools, pins checked; another tenant's tool of the same name is not in it.</summary>
    public async Task<IReadOnlyDictionary<string, CatalogEntry>> GetAsync(string tenant, CancellationToken ct)
    {
        var ttl = TimeSpan.FromSeconds(options.Value.CatalogSeconds);
        // Refresh when it is old or the registry changed (a tool approved, suspended, re-pinned...).
        if (_snapshots.TryGetValue(tenant, out var s) && clock.GetUtcNow() - s.At < ttl && s.Revision == feed.Revision) return s.Entries;
        await _gate.WaitAsync(ct);
        try
        {
            if (_snapshots.TryGetValue(tenant, out var again) && clock.GetUtcNow() - again.At < ttl && again.Revision == feed.Revision) return again.Entries;
            var revision = feed.Revision;
            var tools = await registry.ForTenant(tenant).ListToolsAsync(ct);
            var entries = new Dictionary<string, CatalogEntry>();
            foreach (var group in tools.Where(t => t.Mcp is not null && t.Status == LifecycleStatus.Approved).GroupBy(t => t.Mcp!.Server))
            {
                IList<McpClientTool>? listed = null; string? error = null;
                try { listed = await ListAsync(group.Key, group.First().Mcp!.Audience, ct); }
                catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
                {
                    error = ex.Message;
                    _logger.LogWarning("Could not list tools on {Server}: {Error}", group.Key, ex.Message);
                }
                foreach (var tool in group)
                    entries[tool.Id] = Verify(tool, listed?.Select(t => t.ProtocolTool).ToList(), error);
            }
            foreach (var e in entries.Values.Where(e => e.Status is PinStatus.Mismatch or PinStatus.Unpinned))
                _logger.LogWarning("Hiding {Tool}: upstream {Name} is {Status} (current pin {Pin})", e.Tool.Id, e.Tool.Mcp!.Tool, e.Status, e.CurrentPin);
            _snapshots[tenant] = (entries, clock.GetUtcNow(), revision);
            return entries;
        }
        finally { _gate.Release(); }
    }

    internal static CatalogEntry Verify(ToolDescriptor tool, IReadOnlyList<Tool>? listed, string? error)
    {
        if (listed is null) return new(tool, PinStatus.Unreachable, null, null, error);
        var upstream = listed.FirstOrDefault(t => t.Name == tool.Mcp!.Tool);
        if (upstream is null) return new(tool, PinStatus.Missing, null, null, null);
        var pin = Pin(upstream);
        var status = tool.Mcp!.Pin is null ? PinStatus.Unpinned
            : CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(pin), Encoding.ASCII.GetBytes(tool.Mcp.Pin)) ? PinStatus.Verified
            : PinStatus.Mismatch;
        return new(tool, status, pin, upstream, null);
    }

    /// <summary>sha256 over the parts of a tool definition an agent's model reads: name, description, input schema.</summary>
    public static string Pin(Tool t)
    {
        var canonical = JsonSerializer.Serialize(new { name = t.Name, description = t.Description ?? "", inputSchema = t.InputSchema });
        return "sha256:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }

    private async Task<IList<McpClientTool>> ListAsync(string server, string audience, CancellationToken ct)
    {
        await using var client = await ConnectAsync(UpstreamClients.Catalog, server, await tokens.DiscoveryTokenAsync(audience, ct), null, ct);
        return await client.ListToolsAsync(cancellationToken: ct);
    }

    /// <summary>A client for one tool call: nothing it sends is sent twice (<see cref="UpstreamClients.Calls"/>).</summary>
    public Task<McpClient> ConnectForCallAsync(string server, string token, string? idempotencyKey, CancellationToken ct) =>
        ConnectAsync(UpstreamClients.Calls, server, token, idempotencyKey, ct);

    /// <summary>A short-lived client for one upstream server carrying one token (stateless upstreams: one per call).</summary>
    private async Task<McpClient> ConnectAsync(string httpClient, string server, string token, string? idempotencyKey, CancellationToken ct)
    {
        var endpoint = options.Value.Servers.GetValueOrDefault(server)
                       ?? throw new InvalidOperationException($"McpProxy:Servers:{server} is not configured.");
        var headers = new Dictionary<string, string> { ["Authorization"] = "Bearer " + token };
        if (idempotencyKey is not null) headers["Idempotency-Key"] = idempotencyKey;
        var transport = new HttpClientTransport(new HttpClientTransportOptions
        {
            Endpoint = new Uri(endpoint),
            Name = server,
            AdditionalHeaders = headers,
            TransportMode = HttpTransportMode.StreamableHttp
        }, httpFactory.CreateClient(httpClient), loggers, ownsHttpClient: false);
        return await McpClient.CreateAsync(transport, loggerFactory: loggers, cancellationToken: ct);
    }
}
