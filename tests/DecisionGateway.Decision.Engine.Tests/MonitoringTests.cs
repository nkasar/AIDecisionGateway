using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using DecisionGateway.Abstractions;
using DecisionGateway.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using static DecisionGateway.Decision.Engine.Tests.TestHarness;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>The numbers the alerts (deploy/alerts/rules.yml) are made from.</summary>
public sealed class MonitoringTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static IMeterFactory Factory() => new ServiceCollection().AddMetrics().BuildServiceProvider().GetRequiredService<IMeterFactory>();

    /// <summary>What a gauge or observed counter of this factory says now, by its one tag ("" without).</summary>
    private static Dictionary<string, double> Read(IMeterFactory factory, string instrument)
    {
        var seen = new ConcurrentDictionary<string, double>();
        using var listener = new MeterListener { InstrumentPublished = (i, l) => { if (i.Name == instrument && ReferenceEquals(i.Meter.Scope, factory)) l.EnableMeasurementEvents(i); } };
        void Add(double v, ReadOnlySpan<KeyValuePair<string, object?>> tags) => seen[tags.Length == 0 ? "" : (string)tags[0].Value!] = v;
        listener.SetMeasurementEventCallback<int>((_, v, tags, _) => Add(v, tags));
        listener.SetMeasurementEventCallback<long>((_, v, tags, _) => Add(v, tags));
        listener.SetMeasurementEventCallback<double>((_, v, tags, _) => Add(v, tags));
        listener.Start();
        listener.RecordObservableInstruments();
        return new(seen);
    }

    [Fact]
    public async Task Checks_that_cannot_be_done_are_counted_from_zero_and_refusals_are_not()
    {
        var factory = Factory();
        IMeterFactory revocations;
        var h = new TestHarness { Metrics = new DecisionMetrics(factory) };
        Assert.Equal(0, Read(factory, "gateway.check.failures")["AUDIT.UNAVAILABLE"]);

        h.Fga.Deny.Add("user:bob can_read invoice:INV-77");   // refused, but nothing is broken
        await h.Engine.DecideAsync(Call("invoices.get", new { invoiceId = "INV-77" }), Delegated("bob", "support-copilot", "invoices.read"), Ct);
        Assert.All(Read(factory, "gateway.check.failures").Values, v => Assert.Equal(0, v));

        new DecisionMetrics(factory).Failed([new("BUDGET.EXCEEDED", ""), new("RISK.ERROR_STORM", "")]);   // limits, not faults
        var revoked = new DecisionMetrics(revocations = Factory());
        revoked.Failed([new("CONSENT.REVOCATIONS_UNAVAILABLE", ""), new("ENGINE.TIMEOUT", "")]);
        Assert.Equal(["CONSENT.REVOCATIONS_UNAVAILABLE", "ENGINE.TIMEOUT"], Read(revocations, "gateway.check.failures").Where(f => f.Value == 1).Select(f => f.Key).Order());

        var store = new AuditBacklogTests.Store { Down = true };
        var down = new TestHarness { Metrics = new DecisionMetrics(factory), Audit = store };
        var r = await down.Engine.DecideAsync(Call("payments.pay", new { invoiceId = "INV-42", amount = 10, currency = "USD" }),
            Delegated("alice", "invoice-assistant", "payments.pay", "invoices.read"), Ct);
        Assert.Equal("AUDIT.UNAVAILABLE", r.Reasons.Single().Code);
        Assert.Equal(1, Read(factory, "gateway.check.failures")["AUDIT.UNAVAILABLE"]);
    }

    [Fact]
    public void Lost_audit_records_are_counted_from_zero()
    {
        var factory = Factory();
        var backlog = new AuditBacklog(new AuditBacklogTests.Store { Down = true }, Options.Create(new AuditBacklogOptions { MaxRecords = 0 }),
            NullLogger<AuditBacklog>.Instance, factory);
        Assert.Equal(0, Read(factory, "gateway.audit.not_stored")[""]);
        Assert.False(backlog.TryKeep(new AuditRecord { DecisionId = "d", Timestamp = DateTimeOffset.UtcNow, Tenant = "contoso", Subject = "user:a", Actors = [], Tool = "t",
            ArgumentsHash = "", Decision = DecisionOutcome.Permit, Reasons = [] }, new IOException()));
        Assert.Equal(1, Read(factory, "gateway.audit.not_stored")[""]);
    }

    [Fact]
    public async Task A_broken_audit_chain_shows_and_a_check_that_cannot_finish_is_not_taken_for_a_good_one()
    {
        var (factory, chain) = (Factory(), new AuditBacklogTests.Store());
        var clock = new ManualTicks();
        var monitor = new AuditChainMonitor(chain, Options.Create(new AuditChainMonitorOptions()), NullLogger<AuditChainMonitor>.Instance, clock, factory);

        clock.Advance(TimeSpan.FromHours(1));
        Assert.True(await monitor.CheckAsync(Ct));
        Assert.Equal((0, 0), (Read(factory, "gateway.audit.chain.broken")[""], Read(factory, "gateway.audit.chain.unchecked")[""]));

        chain.Verify = () => new(false, 2, 2, "changed");
        Assert.True(await monitor.CheckAsync(Ct));
        Assert.Equal(1, Read(factory, "gateway.audit.chain.broken")[""]);

        clock.Advance(TimeSpan.FromHours(50));
        chain.Verify = () => throw new IOException("down");
        Assert.False(await monitor.CheckAsync(Ct));
        Assert.Equal((1, 50 * 3600), (Read(factory, "gateway.audit.chain.broken")[""], Read(factory, "gateway.audit.chain.unchecked")[""]));
    }

    private sealed class ManualTicks : TimeProvider
    {
        private long _now;
        public void Advance(TimeSpan by) => _now += by.Ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => _now;
    }

    [Fact]
    public async Task A_dependency_that_fails_or_never_answers_is_down_until_it_answers()
    {
        var factory = Factory();
        var working = false;
        var monitor = new DependencyMonitor(
        [
            new("good", _ => Task.CompletedTask),
            new("refuses", _ => working ? Task.CompletedTask : throw new IOException("refused")),
            new("frozen", _ => working ? Task.CompletedTask : new TaskCompletionSource().Task)   // and doesn't look at the token
        ], NullLogger<DependencyMonitor>.Instance, factory, TimeSpan.FromMilliseconds(200));

        await monitor.AskAllAsync(Ct);
        Assert.Equal(new() { ["good"] = 1, ["refuses"] = 0, ["frozen"] = 0 }, Read(factory, "gateway.dependency.up"));
        working = true;
        await monitor.AskAllAsync(Ct);
        Assert.All(Read(factory, "gateway.dependency.up").Values, v => Assert.Equal(1, v));
    }
}
