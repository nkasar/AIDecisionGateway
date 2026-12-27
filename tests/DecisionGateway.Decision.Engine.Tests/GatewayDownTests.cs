using System.Net;
using System.Net.Http.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.Enforcement.Core;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Http.Resilience;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>
/// The proxies' clients with the shared HTTP defaults, against services that are down, frozen or cut off: always "the
/// gateway is unavailable" (503 to the agent), never an exception the proxies don't know (500).
/// </summary>
public sealed class GatewayDownTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const string Pdp = "pdp.example", Sts = "sts.example", Tool = "tool.example";

    private sealed class Network(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> answer) : HttpMessageHandler
    {
        public int Sent;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Interlocked.Increment(ref Sent);
            return answer(request, ct);
        }
    }

    private static async Task<HttpResponseMessage> Frozen(CancellationToken ct) { await Task.Delay(Timeout.Infinite, ct); return null!; }
    private static Task<HttpResponseMessage> Token() =>
        Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(new { access_token = "t", expires_in = 300 }) });

    private static ServiceProvider Services(Network network)
    {
        var b = Host.CreateApplicationBuilder();
        b.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Gateway:Enforcement:PdpUrl"] = $"http://{Pdp}", ["Gateway:Enforcement:StsTokenUrl"] = $"http://{Sts}/connect/token"
        });
        b.AddServiceDefaults();
        b.Logging.ClearProviders();   // every try fails here, with a stack trace
        b.Services.AddGatewayEnforcement(b.Configuration);
        b.Services.ConfigureHttpClientDefaults(h => h.ConfigurePrimaryHttpMessageHandler(() => network));
        // The shipped limits (10 s, 30 s) and pauses between tries, shortened.
        b.Services.ConfigureAll<HttpStandardResilienceOptions>(o =>
        {
            o.AttemptTimeout.Timeout = TimeSpan.FromMilliseconds(200);
            o.TotalRequestTimeout.Timeout = TimeSpan.FromMilliseconds(500);
            o.CircuitBreaker.SamplingDuration = TimeSpan.FromSeconds(30);
            o.CircuitBreaker.MinimumThroughput = 4;
            o.Retry.Delay = TimeSpan.FromMilliseconds(1);
        });
        return b.Services.BuildServiceProvider();
    }

    private static DecisionRequest Search => TestHarness.Call("kb.search", new { query = "x" });

    [Fact]
    public async Task A_frozen_decision_service_is_unavailable_for_every_question()
    {
        await using var sp = Services(new Network((r, ct) => r.RequestUri!.Host == Sts ? Token() : Frozen(ct)));
        Func<Task>[] questions =
        [
            () => sp.GetRequiredService<DecisionClient>().DecideAsync("a", Search, Ct),
            () => sp.GetRequiredService<DecisionClient>().VisibleToolsAsync("a", Ct),
            () => sp.GetRequiredService<OutputCheckClient>().CheckAsync("a", "dec_1", new OutputCheckRequest { Content = "x", Kind = "http" }, Ct),
            () => sp.GetRequiredService<A2aClient>().DecideAsync("a", "b", "message/send", "h", null, null, Ct)
        ];
        foreach (var ask in questions) await Assert.ThrowsAsync<GatewayUnavailableException>(ask);
    }

    [Fact]
    public async Task A_frozen_token_service_is_unavailable_for_every_token()
    {
        await using var sp = Services(new Network((_, ct) => Frozen(ct)));
        Func<Task>[] tokens =
        [
            () => sp.GetRequiredService<PepTokenProvider>().GetAsync(Ct),
            () => sp.GetRequiredService<ToolTokenClient>().ExchangeAsync("a", "tool:x", "dec_1", null, Ct),
            () => sp.GetRequiredService<ToolTokenClient>().DiscoveryTokenAsync("tool:x", Ct),
            () => sp.GetRequiredService<A2aClient>().TokenForAsync("a", "b", "dec_1", Ct)
        ];
        foreach (var get in tokens) await Assert.ThrowsAsync<GatewayUnavailableException>(get);
    }

    [Fact]
    public async Task It_stays_unavailable_when_the_circuit_breaker_stops_the_calls()
    {
        var network = new Network((r, _) => r.RequestUri!.Host == Sts ? Token() : throw new HttpRequestException("connection refused"));
        await using var sp = Services(network);
        var client = sp.GetRequiredService<DecisionClient>();
        for (var i = 0; i < 10; i++) await Assert.ThrowsAsync<GatewayUnavailableException>(() => client.DecideAsync("a", Search, Ct));
        var before = network.Sent;
        var refused = await Assert.ThrowsAsync<GatewayUnavailableException>(() => client.DecideAsync("a", Search, Ct));
        Assert.Equal(before, network.Sent);   // the breaker is open: nothing was sent
        Assert.IsAssignableFrom<Polly.CircuitBreaker.BrokenCircuitException>(refused.InnerException!.InnerException);
    }

    [Fact]
    public async Task A_failing_tool_server_does_not_stop_the_calls_to_the_decision_service()
    {
        await using var sp = Services(new Network((r, _) => r.RequestUri!.Host switch
        {
            Sts => Token(),
            Tool => throw new HttpRequestException("connection refused"),
            _ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(new { tools = new[] { "kb.search" } }) })
        }));
        using var tool = sp.GetRequiredService<IHttpClientFactory>().CreateClient("a-tool");
        for (var i = 0; i < 10; i++) await Assert.ThrowsAsync<HttpRequestException>(() => tool.GetAsync($"http://{Tool}/", Ct));
        Assert.Equal(["kb.search"], await sp.GetRequiredService<DecisionClient>().VisibleToolsAsync("a", Ct));
    }

    [Fact]
    public async Task An_answer_that_is_cut_off_is_unavailable()
    {
        await using var sp = Services(new Network((r, _) => r.RequestUri!.Host == Sts ? Token()
            : Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{\"decisionId\":\"dec") })));
        await Assert.ThrowsAsync<GatewayUnavailableException>(() => sp.GetRequiredService<DecisionClient>().DecideAsync("a", Search, Ct));
    }

    [Fact]
    public async Task Calls_waiting_for_the_same_token_fail_together()
    {
        var network = new Network((_, ct) => Frozen(ct));
        await using var sp = Services(network);
        var pep = sp.GetRequiredService<PepTokenProvider>();
        var calls = Enumerable.Range(0, 20).Select(_ => pep.GetAsync(Ct)).ToList();
        foreach (var c in calls) await Assert.ThrowsAsync<GatewayUnavailableException>(() => c);
        Assert.InRange(network.Sent, 1, 4);   // one request and its retries, not twenty
        await Assert.ThrowsAsync<GatewayUnavailableException>(() => pep.GetAsync(Ct));
        Assert.True(network.Sent > 1);        // a later call tries again
    }

    [Fact]
    public async Task A_caller_that_goes_away_is_not_an_outage()
    {
        await using var sp = Services(new Network((r, ct) => r.RequestUri!.Host == Sts ? Token() : Frozen(ct)));
        using var caller = new CancellationTokenSource(50);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sp.GetRequiredService<DecisionClient>().DecideAsync("a", Search, caller.Token));
    }
}
