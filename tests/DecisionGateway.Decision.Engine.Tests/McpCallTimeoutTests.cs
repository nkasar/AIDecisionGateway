using System.ComponentModel;
using System.Diagnostics;
using System.Net.Http.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.Enforcement.Core;
using DecisionGateway.McpProxy;
using DecisionGateway.Registry.Client;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>A whole tools/call: an agent, the proxy's handlers and a tool server, over real connections. Only the decision and the tokens are fake.</summary>
public sealed class McpCallTimeoutTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public sealed class Calls { public int Count; }

    [McpServerToolType]
    public sealed class PayTool(Calls calls, IHttpContextAccessor http)
    {
        [McpServerTool(Name = "pay"), Description("Pays an invoice.")]
        public async Task<string> Pay(string how, CancellationToken ct)
        {
            Interlocked.Increment(ref calls.Count);
            if (how == "drop") http.HttpContext!.Abort();
            if (how != "answer") await Task.Delay(Timeout.Infinite, ct);
            return "paid";
        }
    }

    private static WebApplicationBuilder Builder()
    {
        var b = WebApplication.CreateSlimBuilder();
        b.WebHost.UseUrls("http://127.0.0.1:0");
        b.Services.AddHttpContextAccessor();
        return b;
    }

    /// <summary>The tool server, which also plays the STS and the decision service (it permits everything).</summary>
    private static async Task<WebApplication> UpstreamAsync(Calls calls)
    {
        var b = Builder();
        b.Services.AddSingleton(calls);
        b.Services.AddMcpServer().WithHttpTransport(t => t.Stateless = true).WithTools<PayTool>();
        var app = b.Build();
        app.MapPost("/token", () => Results.Json(new { access_token = "t", expires_in = 300 }));
        app.MapPost("/v1/decisions", () => Results.Json(new DecisionResponse { DecisionId = "dec_1", Decision = DecisionOutcome.Permit }));
        app.MapMcp("/mcp");
        await app.StartAsync(Ct);
        return app;
    }

    private static async Task<WebApplication> ProxyAsync(string upstream, Tool pay, int callSeconds)
    {
        var tool = new ToolDescriptor
        {
            Id = "payments.pay", RiskTier = 1, SideEffect = SideEffect.Irreversible, Status = LifecycleStatus.Approved,
            Mcp = new McpBinding { Server = "payments-mcp", Tool = "pay", Audience = "tool:payments-mcp", Pin = UpstreamCatalog.Pin(pay) }
        };
        var registry = new JsonFileRegistry([], [tool], []);
        var b = Builder();
        b.AddServiceDefaults();   // with the retries every client gets
        b.Configuration["Gateway:Enforcement:PdpUrl"] = upstream;
        b.Configuration["Gateway:Enforcement:StsTokenUrl"] = upstream + "/token";
        b.Services.AddGatewayEnforcement(b.Configuration);
        b.Services.Configure<McpProxyOptions>(o => { o.Servers["payments-mcp"] = upstream + "/mcp"; o.CallSeconds = callSeconds; });
        b.Services.AddUpstreamClients();
        b.Services.AddSingleton<IRegistry>(registry).AddSingleton<IRegistryChangeFeed>(registry);
        b.Services.AddSingleton<UpstreamCatalog>().AddSingleton<GatewayMcpHandlers>();
        b.Services.AddMcpServer().WithHttpTransport(t => t.Stateless = true)
            .WithCallToolHandler((r, ct) => r.Services!.GetRequiredService<GatewayMcpHandlers>().CallToolAsync(r, ct));
        var app = b.Build();
        app.MapMcp("/mcp");
        await app.StartAsync(Ct);
        return app;
    }

    private static Task<McpClient> ConnectAsync(string server) => McpClient.CreateAsync(new HttpClientTransport(new HttpClientTransportOptions
    {
        Endpoint = new Uri(server + "/mcp"), TransportMode = HttpTransportMode.StreamableHttp,
        AdditionalHeaders = new Dictionary<string, string> { ["Authorization"] = "Bearer agent" }
    }), cancellationToken: Ct);

    private static async Task<(CallToolResult Result, int Calls, TimeSpan Took)> CallAsync(string how, int callSeconds)
    {
        var calls = new Calls();
        await using var upstream = await UpstreamAsync(calls);
        var url = upstream.Urls.First();
        Tool pay;
        await using (var direct = await ConnectAsync(url)) pay = (await direct.ListToolsAsync(cancellationToken: Ct)).Single().ProtocolTool;
        await using var proxy = await ProxyAsync(url, pay, callSeconds);
        await using var agent = await ConnectAsync(proxy.Urls.First());
        var clock = Stopwatch.StartNew();
        var result = await agent.CallToolAsync("payments.pay", new Dictionary<string, object?> { ["how"] = how }, cancellationToken: Ct);
        var took = clock.Elapsed;
        await Task.Delay(500, Ct);   // a repeat would come now
        return (result, calls.Count, took);
    }

    private static string Text(CallToolResult r) => string.Join(" ", r.Content.OfType<TextContentBlock>().Select(c => c.Text));

    [Fact]
    public async Task A_call_that_is_answered_goes_through()
    {
        var (result, calls, _) = await CallAsync("answer", 30);
        Assert.NotEqual(true, result.IsError);
        Assert.Equal(("paid", 1), (Text(result), calls));
    }

    [Fact]
    public async Task A_call_without_an_answer_ends_at_the_limit_is_made_once_and_says_it_may_have_been_carried_out()
    {
        var (result, calls, took) = await CallAsync("hang", 3);
        Assert.Equal(1, calls);
        Assert.True(result.IsError);
        Assert.Contains("upstream_error", Text(result));
        Assert.Contains("no answer in 3 seconds", Text(result));
        Assert.Contains("may still have been carried out", Text(result));
        Assert.InRange(took, TimeSpan.FromSeconds(2.5), TimeSpan.FromSeconds(20));
    }

    [Fact]
    public async Task A_call_whose_connection_drops_is_made_once_and_says_it_may_have_been_carried_out()
    {
        var (result, calls, _) = await CallAsync("drop", 10);
        Assert.Equal(1, calls);
        Assert.True(result.IsError);
        Assert.Contains("upstream_error", Text(result));
        Assert.Contains("may still have been carried out", Text(result));
    }
}
