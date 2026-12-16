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
        public Task Gate { get; set; } = Task.CompletedTask;
        public List<string?> IfNoneMatch { get; } = [];
        public List<string> Paths { get; } = [];
        public bool Waits { get; set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            await Gate.WaitAsync(ct);
            if (Down) throw new HttpRequestException("connection refused");
            var inm = request.Headers.IfNoneMatch.FirstOrDefault()?.Tag;
            IfNoneMatch.Add(inm);
            Paths.Add(request.RequestUri!.PathAndQuery);
            var resp = inm == $"\"{Snapshot.Revision}\""
                ? new HttpResponseMessage(HttpStatusCode.NotModified)
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(Snapshot, options: JsonFileRegistry.Json) };
            if (Waits) resp.Headers.Add("Registry-Wait", "30");
            return resp;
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
        [new ToolDescriptor { Id = "kb.search", Status = LifecycleStatus.Approved }],
        [new DomainList { Name = "internal", Domains = ["contoso.com"] }]);

    private static (HttpRegistry Registry, FakeRegistryService Service) Create()
    {
        var service = new FakeRegistryService();
        var registry = new HttpRegistry(new Factory(service), new StaticToken(),
            Options.Create(new RegistryOptions { Provider = "Http", Url = "http://registry" }), TimeProvider.System, NullLogger<HttpRegistry>.Instance);
        return (registry, service);
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Each_tenant_sees_its_own_entries_and_the_default_view_is_contoso()
    {
        var (registry, service) = Create();
        service.Snapshot = new RegistrySnapshot("t1",
            [new AgentDescriptor { Id = "report-bot", Owner = "contoso-team", Tenant = "contoso" },
             new AgentDescriptor { Id = "report-bot", Owner = "fabrikam-team", Tenant = "fabrikam" }],
            [new ToolDescriptor { Id = "ledger.read", Tenant = "fabrikam" }],
            [new DomainList { Name = "internal", Domains = ["fabrikam.com"], Tenant = "fabrikam" }]);
        await registry.RefreshAsync(Ct);

        Assert.Equal("fabrikam-team", (await registry.ForTenant("fabrikam").GetAgentAsync("report-bot", Ct))!.Owner);
        Assert.Equal("contoso-team", (await registry.GetAgentAsync("report-bot", Ct))!.Owner);
        Assert.Null(await registry.GetToolAsync("ledger.read", Ct));
        Assert.NotNull(await registry.ForTenant("fabrikam").GetToolAsync("ledger.read", Ct));
        Assert.Null(await registry.GetDomainListAsync("internal", Ct));
        Assert.Empty(await registry.ForTenant("northwind").ListAgentsAsync(Ct));
    }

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
    public async Task Waits_for_changes_when_the_registry_can_hold_requests()
    {
        // P3.7: long polling. The first load notices the registry can wait; later requests ask it to.
        var (registry, service) = Create();
        service.Waits = true;
        var changes = new List<string>();
        registry.Changed += changes.Add;
        Assert.True(await registry.RefreshAsync(Ct));
        Assert.True(registry.ServerWaits);

        // A slow answer (a held request) doesn't block lookups.
        var release = new TaskCompletionSource();
        service.Gate = release.Task;
        service.Snapshot = Snap("r2", LifecycleStatus.Suspended);
        var waiting = registry.WaitForChangeAsync(8, Ct);
        Assert.Equal(LifecycleStatus.Approved, (await registry.GetAgentAsync("report-bot", Ct))!.Status);
        release.SetResult();
        Assert.True(await waiting);
        Assert.Equal("/v1/snapshot?wait=8", service.Paths[^1]);
        Assert.Equal("\"r1\"", service.IfNoneMatch[^1]);
        Assert.Equal(LifecycleStatus.Suspended, (await registry.GetAgentAsync("report-bot", Ct))!.Status);
        Assert.Equal(["r1", "r2"], changes);
        Assert.False(await registry.WaitForChangeAsync(8, Ct));   // 304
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

    [Fact]
    public async Task A_lookup_during_the_first_fetch_waits_for_it()
    {
        var (registry, service) = Create();
        var release = new TaskCompletionSource();
        service.Gate = release.Task;

        var first = registry.RefreshAsync(Ct);                       // the poller's first fetch, still in flight
        var lookup = registry.ListToolsAsync(Ct).AsTask();
        await Task.Delay(50, Ct);
        Assert.False(lookup.IsCompleted);

        release.SetResult();
        await first;
        Assert.Single(await lookup);                                 // not the empty index
        Assert.True((await registry.GetDomainListAsync("internal", Ct))!.Contains("ap@eu.contoso.com"));
    }
}
