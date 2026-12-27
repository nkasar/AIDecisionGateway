using System.Net;
using DecisionGateway.Abstractions;
using DecisionGateway.McpProxy;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>A tool call is sent once: a slow or failing tool may have done its work already.</summary>
public sealed class McpCallOnceTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class Counting(Func<int, CancellationToken, Task<HttpResponseMessage>> answer) : HttpMessageHandler
    {
        public int Sent;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => answer(Interlocked.Increment(ref Sent), ct);
    }

    /// <summary>The proxy's own HTTP clients, with the shared defaults that retry, over a fake network.</summary>
    private static ServiceProvider Clients(Counting network)
    {
        var b = Host.CreateApplicationBuilder();
        b.AddServiceDefaults();
        b.Services.AddUpstreamClients();
        foreach (var name in new[] { UpstreamClients.Catalog, UpstreamClients.Calls })
            b.Services.AddHttpClient(name).ConfigurePrimaryHttpMessageHandler(() => network);
        return b.Services.BuildServiceProvider();
    }

    private static UpstreamCatalog Catalog(IServiceProvider sp) => new(null!, null!, null!,
        Options.Create(new McpProxyOptions { Servers = { ["payments-mcp"] = "http://payments.example/mcp" } }),
        sp.GetRequiredService<IHttpClientFactory>(), TimeProvider.System, sp.GetRequiredService<ILoggerFactory>());

    [Theory]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.RequestTimeout)]
    public async Task A_failing_tool_server_gets_each_message_of_a_call_once(HttpStatusCode status)
    {
        var network = new Counting((_, _) => Task.FromResult(new HttpResponseMessage(status)));
        await using var sp = Clients(network);
        using var http = sp.GetRequiredService<IHttpClientFactory>().CreateClient(UpstreamClients.Calls);
        Assert.Equal(status, (await http.PostAsync("http://payments.example/mcp", new StringContent("{}"), Ct)).StatusCode);
        Assert.Equal(1, network.Sent);
    }

    [Fact]
    public async Task A_dropped_connection_is_not_tried_again()
    {
        var network = new Counting((_, _) => throw new HttpRequestException("connection reset"));
        await using var sp = Clients(network);
        await Assert.ThrowsAnyAsync<Exception>(() => Catalog(sp).ConnectForCallAsync("payments-mcp", "t", "key-1", Ct));
        // The MCP client may fall back to another message, but the same one never goes out again after seconds of waiting.
        Assert.Equal(1, network.Sent);
    }

    [Fact]
    public async Task A_slow_tool_is_waited_for_past_the_shared_10_second_limit()
    {
        var network = new Counting(async (_, ct) => { await Task.Delay(TimeSpan.FromSeconds(11), ct); return new HttpResponseMessage(HttpStatusCode.OK); });
        await using var sp = Clients(network);
        using var http = sp.GetRequiredService<IHttpClientFactory>().CreateClient(UpstreamClients.Calls);
        Assert.Equal(HttpStatusCode.OK, (await http.PostAsync("http://payments.example/mcp", new StringContent("{}"), Ct)).StatusCode);
        Assert.Equal(1, network.Sent);
    }

    [Fact]
    public async Task Reading_the_catalog_is_still_tried_again()
    {
        var network = new Counting((n, _) => Task.FromResult(new HttpResponseMessage(n == 1 ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK)));
        await using var sp = Clients(network);
        using var http = sp.GetRequiredService<IHttpClientFactory>().CreateClient(UpstreamClients.Catalog);
        Assert.Equal(HttpStatusCode.OK, (await http.PostAsync("http://payments.example/mcp", new StringContent("{}"), Ct)).StatusCode);
        Assert.Equal(2, network.Sent);
    }

    [Fact]
    public void An_unanswered_call_that_changes_something_says_it_may_have_been_carried_out()
    {
        var limit = TimeSpan.FromSeconds(60);
        Assert.Contains("may still have been carried out", GatewayMcpHandlers.NoAnswer(new ToolDescriptor { Id = "payments.pay", SideEffect = SideEffect.Irreversible }, limit));
        Assert.DoesNotContain("carried out", GatewayMcpHandlers.NoAnswer(new ToolDescriptor { Id = "kb.search" }, limit));
    }
}
