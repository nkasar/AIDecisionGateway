using System.Diagnostics.Metrics;
using DecisionGateway.Abstractions;
using DecisionGateway.Decision.Fga;
using Microsoft.Extensions.Caching.Hybrid;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using static DecisionGateway.Decision.Engine.Tests.TestHarness;

namespace DecisionGateway.Decision.Engine.Tests;

public sealed class MetricsTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Collects measurements from meters made by one factory only, so parallel tests don't mix.</summary>
    private sealed class Recorder : IDisposable
    {
        private readonly MeterListener _listener = new();
        public List<(string Instrument, double Value, Dictionary<string, object?> Tags)> Measurements { get; } = [];

        public Recorder(IMeterFactory factory)
        {
            _listener.InstrumentPublished = (i, l) => { if (ReferenceEquals(i.Meter.Scope, factory)) l.EnableMeasurementEvents(i); };
            _listener.SetMeasurementEventCallback<long>((i, v, tags, _) => Add(i, v, tags));
            _listener.SetMeasurementEventCallback<double>((i, v, tags, _) => Add(i, v, tags));
            _listener.Start();
        }

        private void Add(Instrument i, double v, ReadOnlySpan<KeyValuePair<string, object?>> tags)
        {
            lock (Measurements) Measurements.Add((i.Name, v, tags.ToArray().ToDictionary(t => t.Key, t => t.Value)));
        }

        public IEnumerable<Dictionary<string, object?>> Tags(string instrument) =>
            Measurements.Where(m => m.Instrument == instrument).Select(m => m.Tags);

        public double Sum(string instrument, string tag, object value) =>
            Measurements.Where(m => m.Instrument == instrument && Equals(m.Tags.GetValueOrDefault(tag), value)).Sum(m => m.Value);

        public void Dispose() => _listener.Dispose();
    }

    private static IMeterFactory Factory() => new ServiceCollection().AddMetrics().BuildServiceProvider().GetRequiredService<IMeterFactory>();

    [Fact]
    public async Task Decisions_are_counted_by_outcome_tool_and_agent()
    {
        var factory = Factory();
        using var rec = new Recorder(factory);
        var h = new TestHarness { Metrics = new DecisionMetrics(factory) };
        h.Fga.Deny.Add("user:bob can_read invoice:INV-77");

        await h.Engine.DecideAsync(Call("invoices.get", new { invoiceId = "INV-42" }), Delegated("alice", "invoice-assistant", "invoices.read"), Ct);
        await h.Engine.DecideAsync(Call("invoices.get", new { invoiceId = "INV-77" }), Delegated("bob", "support-copilot", "invoices.read"), Ct);
        await h.Engine.DecideAsync(Call("made.up.tool", new { }), Delegated("bob", "rogue", "x"), "pep:gateway-proxy", Ct);

        var decisions = rec.Tags("gateway.decisions").ToList();
        Assert.Equal(3, decisions.Count);
        Assert.Contains(decisions, t => (string)t["gateway.outcome"]! == "Permit" && (string)t["gateway.tool"]! == "invoices.get" && (string)t["gateway.agent"]! == "invoice-assistant");
        Assert.Contains(decisions, t => (string)t["gateway.outcome"]! == "Deny" && (string)t["gateway.agent"]! == "support-copilot");
        // Unregistered names never become tag values.
        Assert.Contains(decisions, t => (string)t["gateway.tool"]! == "unknown" && (string)t["gateway.agent"]! == "unknown" && (bool)t["gateway.via_pep"]!);

        Assert.Equal(3, rec.Tags("gateway.decision.duration").Count());
        Assert.Contains(rec.Tags("gateway.decision.stage.duration"), t => (string)t["gateway.stage"]! == "Relationship");
    }

    [Fact]
    public async Task Shadow_calls_that_would_be_denied_are_counted()
    {
        var factory = Factory();
        using var rec = new Recorder(factory);
        var h = new TestHarness { Metrics = new DecisionMetrics(factory) };
        h.Fga.Deny.Add("agent:support-copilot allowed_agent tool:analytics.query");

        await h.Engine.DecideAsync(Call("analytics.query", new { query = "select 1" }), Delegated("bob", "support-copilot", "kb.search"), Ct);

        var shadow = Assert.Single(rec.Tags("gateway.decisions.shadowed"));
        Assert.Equal("Deny", shadow["gateway.would_be"]);
        Assert.Equal("analytics.query", shadow["gateway.tool"]);
        Assert.Equal("Permit", Assert.Single(rec.Tags("gateway.decisions"))["gateway.outcome"]);
    }

    [Fact]
    public async Task Fga_cache_hits_and_misses_are_counted()
    {
        var factory = Factory();
        using var rec = new Recorder(factory);
        var services = new ServiceCollection();
        services.AddHybridCache();
        var cache = services.BuildServiceProvider().GetRequiredService<HybridCache>();
        var state = new FgaState();
        state.Set("store", "model");
        var caching = new CachingFgaAuthorizer(new FakeFga(), cache, state, Options.Create(new OpenFgaOptions { CacheSeconds = 60 }), new FgaMetrics(factory));
        var cacheable = new FgaCheck("agent:report-bot", "can_read", "invoice:INV-42", Cacheable: true);
        var fresh = new FgaCheck("user:alice", "can_pay", "invoice:INV-42");

        await caching.CheckAsync([cacheable, fresh], FgaConsistency.MinimizeLatency, Ct);
        await caching.CheckAsync([cacheable], FgaConsistency.MinimizeLatency, Ct);

        Assert.Equal(1, rec.Sum("gateway.fga.checks", "gateway.cache_result", "hit"));
        Assert.Equal(1, rec.Sum("gateway.fga.checks", "gateway.cache_result", "miss"));
        Assert.Equal(1, rec.Sum("gateway.fga.checks", "gateway.cache_result", "bypass"));
        Assert.Single(rec.Tags("gateway.fga.batch.duration"));
    }
}
