using System.Collections.Concurrent;
using System.Text.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.Decision.Engine;
using DecisionGateway.Infrastructure.Audit;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using static DecisionGateway.Decision.Engine.Tests.TestHarness;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>What goes ahead without its audit record being stored is recorded later, or doesn't go ahead.</summary>
public sealed class AuditBacklogTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly GatewayPrincipal Alice = Delegated("alice", "support-copilot", "kb.search");
    private static readonly GatewayPrincipal Payer = Delegated("alice", "invoice-assistant", "payments.pay", "invoices.read");
    private static DecisionRequest Search(string query = "x") => Call("kb.search", new { query });
    private static DecisionRequest Pay => Call("payments.pay", new { invoiceId = "INV-42", amount = 10, currency = "USD" });

    /// <summary>A store that can be down, refuse a record for good, or store one and lose the answer.</summary>
    internal sealed class Store : IAuditSink
    {
        public InMemoryAuditSink Inner { get; } = new();
        public volatile bool Down;
        public bool LoseAnswer { get; set; }
        public Func<AuditRecord, bool> Refuses { get; set; } = _ => false;
        public async ValueTask<AuditRecord> AppendAsync(AuditRecord record, CancellationToken ct = default)
        {
            if (Down) throw new IOException("audit down");
            if (Refuses(record)) throw new AuditRecordRejectedException("can't store it", new IOException());
            var stored = await Inner.AppendAsync(record, ct);
            return LoseAnswer ? throw new IOException("connection reset") : stored;
        }
        public ValueTask<AuditRecord?> GetAsync(string decisionId, CancellationToken ct = default) => Down ? throw new IOException("audit down") : Inner.GetAsync(decisionId, ct);
        public ValueTask<IReadOnlyList<AuditRecord>> RecentAsync(int limit, CancellationToken ct = default) => Inner.RecentAsync(limit, ct);
        public Func<AuditVerification>? Verify { get; set; }
        public ValueTask<AuditVerification> VerifyAsync(CancellationToken ct = default) => Verify is null ? Inner.VerifyAsync(ct) : ValueTask.FromResult(Verify());
        public ValueTask<AuditPage> SearchAsync(AuditQuery query, CancellationToken ct = default) => Inner.SearchAsync(query, ct);
        public ValueTask<AuditRecordCheck?> CheckAsync(string decisionId, CancellationToken ct = default) => Inner.CheckAsync(decisionId, ct);
    }

    private sealed class Lines : ILogger<AuditBacklog>
    {
        public ConcurrentQueue<(LogLevel Level, string Text)> All { get; } = new();
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel level) => true;
        public void Log<TState>(LogLevel level, EventId id, TState state, Exception? ex, Func<TState, Exception?, string> text) => All.Enqueue((level, text(state, ex)));
    }

    internal static AuditBacklog Backlog(IAuditSink store, int max = 100, ILogger<AuditBacklog>? log = null) =>
        new(store, Options.Create(new AuditBacklogOptions { MaxRecords = max }), log ?? NullLogger<AuditBacklog>.Instance);

    private static async Task<List<AuditRecord>> Stored(Store store) => [.. (await store.Inner.RecentAsync(1000, Ct)).OrderBy(r => r.Sequence)];

    [Fact]
    public async Task A_low_risk_call_during_an_outage_is_recorded_once_the_store_works_again()
    {
        var store = new Store { Down = true };
        var backlog = Backlog(store);
        var h = new TestHarness { Audit = store, Backlog = backlog };
        var r = await h.Engine.DecideAsync(Search(), Alice, Ct);
        Assert.Equal(DecisionOutcome.Permit, r.Decision);
        Assert.False(await backlog.DrainAsync(Ct));   // still down: it keeps waiting
        Assert.Equal(1, backlog.Waiting);

        store.Down = false;
        var before = await h.Engine.DecideAsync(Search("y"), Alice, Ct);
        Assert.True(await backlog.DrainAsync(Ct));
        Assert.Equal(0, backlog.Waiting);
        var stored = await Stored(store);
        Assert.Equal([before.DecisionId, r.DecisionId], stored.Select(x => x.DecisionId));
        Assert.Equal((DecisionOutcome.Permit, "kb.search"), (stored[1].Decision, stored[1].Tool));
        Assert.True(stored[1].Timestamp <= stored[0].Timestamp);   // when it was decided, not when it was written
        Assert.True((await store.VerifyAsync(Ct)).Valid);
    }

    [Fact]
    public async Task When_no_more_records_can_be_kept_low_risk_calls_are_refused_too()
    {
        var store = new Store { Down = true };
        var h = new TestHarness { Audit = store, Backlog = Backlog(store, max: 2) };
        Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(Search("1"), Alice, Ct)).Decision);
        Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(Search("2"), Alice, Ct)).Decision);
        var third = await h.Engine.DecideAsync(Search("3"), Alice, Ct);
        Assert.Equal((DecisionOutcome.Deny, "AUDIT.UNAVAILABLE"), (third.Decision, third.Reasons[0].Code));
        Assert.Equal(2, h.Backlog!.Waiting);

        store.Down = false;
        Assert.True(await h.Backlog.DrainAsync(Ct));
        Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(Search("4"), Alice, Ct)).Decision);
    }

    [Fact]
    public async Task Without_a_backlog_a_low_risk_call_is_refused()
    {
        var h = new TestHarness { Audit = new FailingAudit(), Backlog = null };
        Assert.Equal("AUDIT.UNAVAILABLE", (await h.Engine.DecideAsync(Search(), Alice, Ct)).Reasons[0].Code);
    }

    [Fact]
    public async Task A_risky_call_is_still_refused_and_the_record_written_later_says_so()
    {
        var store = new Store { Down = true };
        var h = new TestHarness { Audit = store, Backlog = Backlog(store) };
        var r = await h.Engine.DecideAsync(Pay, Payer, Ct);
        Assert.Equal((DecisionOutcome.Deny, "AUDIT.UNAVAILABLE"), (r.Decision, r.Reasons[0].Code));

        store.Down = false;
        Assert.True(await h.Backlog!.DrainAsync(Ct));
        var stored = Assert.Single(await Stored(store));
        Assert.Equal((r.DecisionId, DecisionOutcome.Deny, "AUDIT.UNAVAILABLE", 0), (stored.DecisionId, stored.Decision, stored.Reasons[0].Code, stored.Obligations.Count));
    }

    [Fact]
    public async Task A_record_stored_although_its_answer_was_lost_is_not_stored_twice()
    {
        var store = new Store { LoseAnswer = true };
        var h = new TestHarness { Audit = store, Backlog = Backlog(store) };
        await h.Engine.DecideAsync(Search(), Alice, Ct);
        Assert.Equal(1, h.Backlog!.Waiting);
        store.LoseAnswer = false;
        Assert.True(await h.Backlog.DrainAsync(Ct));
        Assert.Single(await Stored(store));
    }

    [Fact]
    public async Task A_record_the_store_refuses_is_logged_whole_and_does_not_hold_up_the_others()
    {
        var store = new Store { Down = true };
        var log = new Lines();
        var backlog = Backlog(store, log: log);
        var h = new TestHarness { Audit = store, Backlog = backlog };
        var bad = await h.Engine.DecideAsync(Search("bad"), Alice, Ct);
        for (var i = 0; i < 40; i++) await h.Engine.DecideAsync(Search($"q{i}"), Alice, Ct);
        var waiting = backlog.Waiting;
        store.Refuses = r => r.DecisionId == bad.DecisionId;
        store.Down = false;
        Assert.True(await backlog.DrainAsync(Ct));
        Assert.Equal(waiting - 1, (await Stored(store)).Count);
        Assert.Equal(0, backlog.Waiting);
        Assert.Contains(bad.DecisionId, Assert.Single(log.All, l => l.Level == LogLevel.Critical).Text);

        // Refused while it's decided: not kept, as trying again is no use.
        store.Refuses = _ => true;
        Assert.Equal("AUDIT.UNAVAILABLE", (await h.Engine.DecideAsync(Search("z"), Alice, Ct)).Reasons[0].Code);
        Assert.Equal(0, backlog.Waiting);
    }

    [Fact]
    public async Task The_service_writes_what_waits_by_itself()
    {
        var store = new Store { Down = true };
        using var backlog = Backlog(store);
        await backlog.StartAsync(Ct);
        await new TestHarness { Audit = store, Backlog = backlog }.Engine.DecideAsync(Search(), Alice, Ct);
        store.Down = false;
        for (var i = 0; i < 200 && backlog.Waiting > 0; i++) await Task.Delay(50, Ct);
        Assert.Single(await Stored(store));
        await backlog.StopAsync(Ct);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_service_that_stops_writes_what_waits_or_puts_it_in_its_log(bool stillDown)
    {
        var store = new Store { Down = true };
        var log = new Lines();
        using var backlog = Backlog(store, log: log);
        await backlog.StartAsync(Ct);
        var r = await new TestHarness { Audit = store, Backlog = backlog }.Engine.DecideAsync(Search(), Alice, Ct);
        store.Down = stillDown;
        await backlog.StopAsync(Ct);
        Assert.Equal(stillDown ? 0 : 1, (await Stored(store)).Count);
        var lost = log.All.Where(l => l.Level == LogLevel.Critical).ToList();
        Assert.Equal(stillDown ? 1 : 0, lost.Count);
        if (stillDown) Assert.Contains($"\"decisionId\":\"{r.DecisionId}\"", lost[0].Text);
    }
}
