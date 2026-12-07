using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ModelContextProtocol.Client;

namespace DecisionGateway.Sdk;

/// <summary>
/// Everything an agent needs to reach tools through the gateway, for one identity (an agent, or an agent
/// acting for one user): its token, the decision client, an <see cref="HttpClient"/> for the gateway proxy
/// and an MCP connection to the gateway MCP proxy. The agent never holds a tool's own credentials.
/// </summary>
public sealed class GatewayAgentClient : IDisposable
{
    private readonly HttpClient _plain;
    private readonly ILoggerFactory? _loggers;

    public GatewayAgentClient(GatewayAgentOptions options, ISubjectTokenSource? user = null,
        HttpMessageHandler? innerHandler = null, ILoggerFactory? loggers = null, TimeProvider? clock = null)
    {
        Options = options;
        _loggers = loggers;
        var inner = innerHandler ?? new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(5) };
        _plain = new HttpClient(inner, disposeHandler: innerHandler is null);
        Tokens = new GatewayTokenProvider(_plain, options, user, clock);
        Decisions = new GatewayDecisionClient(_plain, Tokens, options);
        Http = new HttpClient(new GatewayHttpHandler(Tokens) { InnerHandler = inner }, disposeHandler: false);
        if (!string.IsNullOrWhiteSpace(options.ProxyUrl)) Http.BaseAddress = new Uri(options.ProxyUrl.TrimEnd('/') + "/");
    }

    public GatewayAgentOptions Options { get; }
    public GatewayTokenProvider Tokens { get; }
    public GatewayDecisionClient Decisions { get; }

    /// <summary>Sends the gateway token (and the current idempotency key) on every request. Base address: the gateway proxy.</summary>
    public HttpClient Http { get; }

    /// <summary>
    /// An MCP client connected to the gateway MCP proxy. Its tools are already filtered to what this
    /// identity may use; refusals come back as error results (see <see cref="GatewayRefusal.TryFrom"/>).
    /// </summary>
    public async Task<McpClient> ConnectMcpAsync(McpClientOptions? clientOptions = null, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(Options.McpUrl))
            throw new InvalidOperationException("Set GatewayAgentOptions.McpUrl to connect to the gateway MCP proxy.");
        var transport = new HttpClientTransport(new HttpClientTransportOptions
        {
            Endpoint = new Uri(Options.McpUrl),
            Name = "decision-gateway",
            TransportMode = HttpTransportMode.StreamableHttp
        }, Http, _loggers, ownsHttpClient: false);
        return await McpClient.CreateAsync(transport, clientOptions, _loggers, ct);
    }

    public void Dispose()
    {
        Http.Dispose();
        _plain.Dispose();
    }
}

public static class GatewayAgentServiceCollectionExtensions
{
    /// <summary>
    /// Registers a <see cref="GatewayAgentClient"/> singleton from <see cref="GatewayAgentOptions"/>
    /// (section <c>Gateway:Agent</c> when bound by the caller). Register an <see cref="ISubjectTokenSource"/>
    /// to act for a user; without one the agent uses client credentials.
    /// </summary>
    public static IServiceCollection AddDecisionGatewayAgent(this IServiceCollection services, Action<GatewayAgentOptions>? configure = null)
    {
        var builder = services.AddOptions<GatewayAgentOptions>();
        if (configure is not null) builder.Configure(configure);
        services.AddSingleton(sp => new GatewayAgentClient(
            sp.GetRequiredService<IOptions<GatewayAgentOptions>>().Value,
            sp.GetService<ISubjectTokenSource>(),
            loggers: sp.GetService<ILoggerFactory>(),
            clock: sp.GetService<TimeProvider>()));
        services.AddSingleton(sp => new GatewayToolGuard(sp.GetRequiredService<GatewayAgentClient>()));
        return services;
    }
}
