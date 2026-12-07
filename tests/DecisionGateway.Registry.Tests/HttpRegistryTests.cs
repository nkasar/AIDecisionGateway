using System.Net;
using System.Net.Http.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.Registry.Client;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Registry.Tests;

/// <summary>The live registry client: ETag polling, change events, fail static after the first load, fail closed before it.</summary>
public sealed class HttpRegistryTests
{
    private sealed class FakeRegistryService : HttpMessageHandler
    {
        public RegistrySnapshot Snapshot { get; set; } = Snap("r1", LifecycleStatus.Approved);
        public bool Down { get; set; }
        public List<string?> IfNoneMatch { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (Down) throw new HttpRequestException("connection refused");
            var inm = request.Headers.IfNoneMatch.FirstOrDefault()?.Tag;
            IfNoneMatch.Add(inm);
            if (inm == $"\"{Snapshot.Revision}\"") return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotModified));
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(Snapshot, options: JsonFileRegistry.Json) });
        }
    }

    private sealed class Factory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private sealed class StaticToken : IRegistryTokenSource
    {
        public Task<string> GetTokenAsync(CancellationToken ct) => Task.FromResult("t");
        public void Invalidate() { }
    }

    private static RegistrySnapshot Snap(string revision, LifecycleStatus status) => new(revision,
        [new AgentDescriptor { Id = "report-bot", Status = status, Tools = ["kb.search"] }],
        [new ToolDescriptor { Id = "kb.search", Status = LifecycleStatus.Approved }]);

    private static (HttpRegistry Registry, FakeRegistryService Service) Create()
    {
        var service = new FakeRegistryService();
        var registry = new HttpRegistry(new Factory(service), new StaticToken(),
            Options.Create(new RegistryOptions { Provider = "Http", Url = "http://registry" }), TimeProvider.System, NullLogger<HttpRegistry>.Instance);
        return (registry, service);
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Loads_then_asks_with_the_etag_and_raises_changed_only_on_change()
    {
        var (registry, service) = Create();
        var changes = new List<string>();
        registry.Changed += changes.Add;

        Assert.True(await registry.RefreshAsync(Ct));
        Assert.Equal(LifecycleStatus.Approved, (await registry.GetAgentAsync("report-bot", Ct))!.Status);
        Assert.False(await registry.RefreshAsync(Ct));                 // 304
        Assert.Equal([null, "\"r1\""], service.IfNoneMatch);

        service.Snapshot = Snap("r2", LifecycleStatus.Suspended);
        Assert.True(await registry.RefreshAsync(Ct));
        Assert.Equal(LifecycleStatus.Suspended, (await registry.GetAgentAsync("report-bot", Ct))!.Status);
        Assert.Equal(["r1", "r2"], changes);
    }

    [Fact]
    public async Task Keeps_the_last_snapshot_while_the_registry_is_down()
    {
        var (registry, service) = Create();
        await registry.RefreshAsync(Ct);
        service.Down = true;
        await Assert.ThrowsAsync<HttpRequestException>(() => registry.RefreshAsync(Ct));

        Assert.NotNull(await registry.GetAgentAsync("report-bot", Ct));
        var health = await registry.CheckHealthAsync(new HealthCheckContext(), Ct);
        Assert.Equal(HealthStatus.Degraded, health.Status);
    }

    [Fact]
    public async Task Finds_nothing_before_the_first_snapshot()
    {
        var (registry, service) = Create();
        service.Down = true;
        Assert.Null(await registry.GetAgentAsync("report-bot", Ct));
        Assert.Empty(await registry.ListToolsAsync(Ct));
        Assert.False(registry.IsLoaded);
        Assert.Equal(HealthStatus.Unhealthy, (await registry.CheckHealthAsync(new HealthCheckContext(), Ct)).Status);

        // The first lookup after it comes back loads the snapshot on the spot.
        service.Down = false;
        await Task.Delay(1100, Ct); // lookups retry at most once a second
        Assert.NotNull(await registry.GetAgentAsync("report-bot", Ct));
    }
}
