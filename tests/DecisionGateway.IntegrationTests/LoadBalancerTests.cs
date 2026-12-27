using System.Net;
using System.Text;
using DotNet.Testcontainers.Builders;
using DotNet.Testcontainers.Containers;
using DotNet.Testcontainers.Networks;

namespace DecisionGateway.IntegrationTests;

/// <summary>
/// The HA load balancer (deploy/ha/nginx.conf, as shipped) in front of two stand-in replicas that note every request:
/// a tool call that reached a replica is never sent to the other one; a decision or token request is.
/// </summary>
[Trait("Category", "Integration")]
public sealed class LoadBalancerTests : IAsyncLifetime
{
    private const string Image = "nginx:1.29-alpine";   // as docker-compose.ha.yml
    private const int Sts = 5100, Pdp = 5200, Proxy = 5300, McpProxy = 5400;
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // 444: closes the connection without an answer, after taking the request.
    private const string Replica = """
        server {
            listen 8080;
            location /drop { return 444; }
            location /withheld { return 502; }
            location / { return 200 "ok"; }
            # Answers after 8.8 s, by waiting for a DNS server that doesn't exist.
            location = /v1/a2a/decisions {
                resolver 192.0.2.1; resolver_timeout 8800ms;
                set $nowhere nowhere.example; proxy_pass http://$nowhere;
                error_page 502 =200 /slow-answer;
            }
        }
        """;

    private INetwork _network = null!;
    private IContainer[] _replicas = null!;
    private IContainer _lb = null!;
    private readonly HttpClient _http = new();

    public async ValueTask InitializeAsync()
    {
        _network = new NetworkBuilder().Build();
        await _network.CreateAsync();
        _replicas = Enumerable.Range(0, 2).Select(_ => new ContainerBuilder(Image)
            .WithNetwork(_network).WithNetworkAliases("sts", "pdp", "proxy", "mcp-proxy")
            .WithResourceMapping(Encoding.UTF8.GetBytes(Replica), "/etc/nginx/conf.d/default.conf")
            .WithWaitStrategy(Wait.ForUnixContainer().UntilMessageIsLogged("start worker process"))
            .Build()).ToArray();
        await Task.WhenAll(_replicas.Select(r => r.StartAsync()));
        _lb = new ContainerBuilder(Image).WithNetwork(_network)
            .WithPortBinding(Sts, true).WithPortBinding(Pdp, true).WithPortBinding(Proxy, true).WithPortBinding(McpProxy, true).WithPortBinding(8088, true)
            .WithResourceMapping(await File.ReadAllBytesAsync(Path.Combine(AppContext.BaseDirectory, "ha", "nginx.conf")), "/etc/nginx/nginx.conf")
            .WithWaitStrategy(Wait.ForUnixContainer().UntilHttpRequestIsSucceeded(r => r.ForPort(8088).ForPath("/health")))
            .Build();
        await _lb.StartAsync();
    }

    public async ValueTask DisposeAsync()
    {
        _http.Dispose();
        if (_lb is not null) await _lb.DisposeAsync();
        foreach (var r in _replicas ?? []) await r.DisposeAsync();
        await _network.DisposeAsync();
    }

    private async Task<HttpStatusCode> PostAsync(int port, string path)
    {
        using var r = await _http.PostAsync($"http://{_lb.Hostname}:{_lb.GetMappedPublicPort(port)}{path}", new StringContent("{}"), Ct);
        return r.StatusCode;
    }

    private async Task<int> ReceivedAsync(string path)
    {
        await Task.Delay(1000, Ct);   // the replicas' logs
        var logs = await Task.WhenAll(_replicas.Select(r => r.GetLogsAsync(ct: Ct)));
        return logs.Sum(l => l.Stdout.Split('\n').Count(line => line.Contains($"POST {path} ", StringComparison.Ordinal)));
    }

    [Theory]
    [InlineData(Proxy, "/drop", 1)]
    [InlineData(Proxy, "/withheld", 1)]
    [InlineData(McpProxy, "/drop", 1)]
    [InlineData(McpProxy, "/withheld", 1)]
    [InlineData(Pdp, "/drop", 2)]       // asking for a decision again is safe
    [InlineData(Pdp, "/withheld", 2)]
    [InlineData(Sts, "/drop", 2)]
    [InlineData(Sts, "/withheld", 2)]
    public async Task A_request_that_reached_a_replica_goes_to_the_other_only_for_decisions_and_tokens(int port, string what, int times)
    {
        var path = $"{what}/{port}";
        Assert.Equal(HttpStatusCode.BadGateway, await PostAsync(port, path));
        Assert.Equal(times, await ReceivedAsync(path));
    }

    [Fact]
    public async Task With_a_replica_gone_every_call_still_gets_through_once()
    {
        int[] ports = [Sts, Pdp, Proxy, McpProxy];
        foreach (var port in ports) Assert.Equal(HttpStatusCode.OK, await PostAsync(port, "/warm"));   // both addresses are known
        await _replicas[0].StopAsync(Ct);
        foreach (var port in ports)
        {
            var path = $"/gone/{port}";
            for (var i = 0; i < 5; i++) Assert.Equal(HttpStatusCode.OK, await PostAsync(port, path));
            Assert.Equal(5, await ReceivedAsync(path));
        }
    }

    [Fact]
    public async Task A_slow_decision_is_waited_for_and_not_asked_for_twice()
    {
        // As slow as a healthy replica may be (Gateway:Decision:LimitSeconds, 9 s). Asked twice, the caller's proof is a replay.
        var clock = System.Diagnostics.Stopwatch.StartNew();
        Assert.Equal(HttpStatusCode.OK, await PostAsync(Pdp, "/v1/a2a/decisions"));
        Assert.InRange(clock.Elapsed.TotalSeconds, 8.5, 9.5);
        Assert.Equal(1, await ReceivedAsync("/v1/a2a/decisions"));
    }

    [Fact]
    public async Task With_a_replica_frozen_every_decision_and_token_is_answered_in_the_time_the_proxies_wait()
    {
        (int Port, string Path)[] calls = [(Pdp, "/v1/decisions"), (Pdp, "/v1/tools/visible"), (Sts, "/connect/token")];
        foreach (var (port, path) in calls) Assert.Equal(HttpStatusCode.OK, await PostAsync(port, path));
        await _replicas[0].PauseAsync(Ct);   // takes connections, answers nothing
        try
        {
            await Task.WhenAll(Enumerable.Range(0, 12).Select(async i =>
            {
                var clock = System.Diagnostics.Stopwatch.StartNew();
                var (port, path) = calls[i % calls.Length];
                Assert.Equal(HttpStatusCode.OK, await PostAsync(port, path));
                Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), $"{path} took {clock.Elapsed}");
            }));
        }
        finally { await _replicas[0].UnpauseAsync(CancellationToken.None); }
    }
}
