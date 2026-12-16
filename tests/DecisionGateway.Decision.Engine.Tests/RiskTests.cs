using System.Text.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.Decision.Engine.Risk;
using DecisionGateway.Infrastructure.Audit;
using DecisionGateway.Policy;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using static DecisionGateway.Decision.Engine.Tests.TestHarness;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>Risk scoring, baselines, error storms and owner alerts (P3.6).</summary>
public sealed class RiskTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly GatewayPrincipal Alice = Delegated("alice", "invoice-assistant", "payments.pay", "invoices.read");
    private static readonly GatewayPrincipal Bob = Delegated("bob", "invoice-assistant", "payments.pay", "invoices.read");

    /// <summary>Alice's token without the invoices scope: every invoice read is refused (SCOPE), after the Risk stage.</summary>
    private static readonly GatewayPrincipal AliceUnscoped = Delegated("alice", "invoice-assistant", "payments.pay");
    private static DecisionRequest Pay(double amount) => Call("payments.pay", new { invoiceId = "INV-42", amount, currency = "USD" });
    private static DecisionRequest Get(string id = "INV-42") => Call("invoices.get", new { invoiceId = id });

    /// <summary>Wednesday 2026-12-09, 03:10 UTC: an hour the baseline below has never seen.</summary>
    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static readonly DateTimeOffset Night = new(2026, 12, 9, 3, 10, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Day = new(2026, 12, 9, 11, 10, 0, TimeSpan.Zero);

    /// <summary>Two weeks of invoice-assistant reading invoices and paying small amounts, 9:00 to 17:00 UTC.</summary>
    private static AgentBaseline UsualInvoiceAssistant(long calls = 400, int days = 10)
    {
        var hours = new long[24];
        for (var h = 9; h < 17; h++) hours[h] = calls / 8;
        return new AgentBaseline
        {
            Agent = "invoice-assistant", From = Day.AddDays(-14), To = Day, Calls = calls, ActiveDays = days,
            Tools = new Dictionary<string, long> { ["invoices.get"] = calls / 2, ["kb.search"] = calls / 2 },
            Hours = hours, PeakPerMinute = 4,
            Amounts = new Dictionary<string, AmountStats>()
        };
    }

    private static PolicyStore ShippedPolicies()
    {
        var store = new PolicyStore(Options.Create(new PolicyOptions { RequireSignature = false }), NullLogger<PolicyStore>.Instance, runtime: Cedar);
        Assert.True(store.Activate(PolicyBundle.FromDirectory(Path.Combine(AppContext.BaseDirectory, "policies", "cedar"), "test"), signed: false, "test").Ok);
        return store;
    }

    // ---------------- scoring ----------------

    [Fact]
    public async Task Without_a_baseline_only_live_signals_and_taint_count()
    {
        var h = new TestHarness { Risk = new RiskOptions(), Clock = new Clock(Night) };
        await h.Ledger.MarkTaintedAsync(RunKey.Of("contoso", "user:alice", ["agent:invoice-assistant"], null), "mail.read", Ct);

        var r = await h.Engine.DecideAsync(Get(), Alice, Ct);

        var risk = (await h.Audit.GetAsync(r.DecisionId, Ct))!.Risk!;
        Assert.False(risk.BaselineReady);
        Assert.Equal((30, RiskCodes.TaintedRun), (risk.Score, Assert.Single(risk.Signals).Code)); // no new_tool, off_hours: no baseline yet
        Assert.Contains(r.Stages, s => s is { Stage: "Risk", Detail: "risk 30: tainted_run" });
    }

    [Fact]
    public async Task A_baseline_with_too_little_history_raises_nothing()
    {
        var h = new TestHarness { Risk = new RiskOptions(), Clock = new Clock(Night) };
        h.Baselines.Replace([UsualInvoiceAssistant(calls: 40)], Day);

        var r = await h.Engine.DecideAsync(Pay(500), Alice, Ct);

        Assert.Equal(0, (await h.Audit.GetAsync(r.DecisionId, Ct))!.Risk!.Score);
    }

    [Fact]
    public async Task An_unusual_payment_scores_high_and_policy_asks_a_person()
    {
        var h = new TestHarness { Risk = new RiskOptions(), Clock = new Clock(Night), Policy = ShippedPolicies() };
        var usual = UsualInvoiceAssistant();
        // payments.pay is not among its tools (new), but amounts were seen for it (e.g. under another agent version).
        h.Baselines.Replace([usual with { Amounts = new Dictionary<string, AmountStats> { ["payments.pay"] = new(30, 50, 120, 200) } }], Day);

        var r = await h.Engine.DecideAsync(Pay(500), Alice, Ct);

        var risk = (await h.Audit.GetAsync(r.DecisionId, Ct))!.Risk!;
        Assert.Equal([RiskCodes.NewTool, RiskCodes.OffHours, RiskCodes.HighAmount], risk.Signals.Select(s => s.Code));
        Assert.Equal((70, 500m), (risk.Score, risk.Amount));
        Assert.Equal(DecisionOutcome.RequireApproval, r.Decision);
        var reason = Assert.Single(r.Reasons, x => x.Code == "POLICY.HIGH_RISK");
        Assert.Contains("risk 70: new_tool, off_hours, high_amount", reason.Message);
        var policy = (await h.Audit.GetAsync(r.DecisionId, Ct))!.Policy!;
        Assert.Equal(70, policy.Request.Context["risk"]!["score"]!.GetValue<int>()); // what Cedar saw, kept for replay
    }

    [Fact]
    public async Task The_same_payment_in_working_hours_on_a_known_tool_is_not_escalated_by_risk()
    {
        var h = new TestHarness { Risk = new RiskOptions(), Clock = new Clock(Day), Policy = ShippedPolicies() };
        var usual = UsualInvoiceAssistant();
        h.Baselines.Replace([usual with
        {
            Tools = new Dictionary<string, long>(usual.Tools) { ["payments.pay"] = 30 },
            Amounts = new Dictionary<string, AmountStats> { ["payments.pay"] = new(30, 400, 600, 900) }
        }], Day);

        var r = await h.Engine.DecideAsync(Pay(500), Alice, Ct);

        Assert.Equal(0, (await h.Audit.GetAsync(r.DecisionId, Ct))!.Risk!.Score);
        Assert.Equal(DecisionOutcome.PermitWithObligations, r.Decision);
    }

    [Fact]
    public async Task A_burst_against_the_usual_peak_is_a_signal()
    {
        var h = new TestHarness { Risk = new RiskOptions { BurstMinimum = 10 }, Clock = new Clock(Day) };
        h.Baselines.Replace([UsualInvoiceAssistant()], Day); // usual peak: 4 a minute
        for (var i = 0; i < 13; i++) h.RiskCounters.CountCall("invoice-assistant", Day); // more than 3 x 4

        var r = await h.Engine.DecideAsync(Get(), Alice, Ct);

        var signal = Assert.Single((await h.Audit.GetAsync(r.DecisionId, Ct))!.Risk!.Signals);
        Assert.Equal(RiskCodes.Burst, signal.Code);
        Assert.StartsWith("13 calls in the last minute", signal.Detail);
    }

    [Fact]
    public async Task Unreadable_counters_score_without_live_signals_and_never_refuse()
    {
        var h = new TestHarness { Risk = new RiskOptions(), RiskCounters = new BrokenCounters(), Clock = new Clock(Day) };

        var r = await h.Engine.DecideAsync(Get(), Alice, Ct);

        Assert.Equal(DecisionOutcome.Permit, r.Decision);
        Assert.Equal(0, (await h.Audit.GetAsync(r.DecisionId, Ct))!.Risk!.Score);
    }

    [Fact]
    public async Task With_scoring_off_nothing_changes()
    {
        var h = new TestHarness { Risk = new RiskOptions { Enabled = false } };
        var r = await h.Engine.DecideAsync(Get(), Alice, Ct);
        Assert.Null((await h.Audit.GetAsync(r.DecisionId, Ct))!.Risk);
        Assert.Contains(r.Stages, s => s is { Stage: "Risk", Result: "pass", Detail: null });
    }

    [Theory]
    [InlineData(5)]
    [InlineData("5")]
    [InlineData("five")]
    public void Amounts_are_read_from_numbers_and_numeric_strings(object value)
    {
        var args = new Dictionary<string, JsonElement> { ["amount"] = JsonSerializer.SerializeToElement(value) };
        Assert.Equal(value is "five" ? null : 5m, RiskStage.AmountOf(args, ["amount"]));
    }

    // ---------------- error storms ----------------

    [Fact]
    public async Task An_error_storm_pauses_the_agent_for_that_user_once_audits_it_and_tells_the_owner()
    {
        var h = new TestHarness { Risk = new RiskOptions { StormThreshold = 5 }, Clock = new Clock(Day) };

        for (var i = 0; i < 5; i++)
            Assert.Equal(DecisionOutcome.Deny, (await h.Engine.DecideAsync(Get(), AliceUnscoped, Ct)).Decision);

        var paused = await h.Engine.DecideAsync(Get(), Alice, Ct);
        Assert.Equal((DecisionOutcome.Deny, RiskCodes.ErrorStorm), (paused.Decision, paused.Reasons[0].Code));
        Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(Get(), Bob, Ct)).Decision); // only alice's calls

        for (var i = 0; i < 3; i++) await h.Engine.DecideAsync(Get(), AliceUnscoped, Ct); // already paused: no second alert
        var alert = Assert.Single(h.Alerts.Sent);
        Assert.Equal(("group:finance-engineering", "invoice-assistant", "error_storm"), (alert.Owner, alert.Agent, alert.Kind));
        Assert.Contains("user:alice", alert.Body);

        var record = Assert.Single((await h.Audit.SearchAsync(new AuditQuery { Tool = AuditKinds.RiskTool }, Ct)).Items);
        Assert.Equal((AuditKinds.Admin, "RISK.PAUSED", "pause:invoice-assistant/user:alice"), (record.Kind, record.Reasons[0].Code, record.Resource));
        var pause = Assert.Single(await h.RiskCounters.PausesAsync(Day, Ct));
        Assert.Equal(Day + TimeSpan.FromMinutes(15), pause.Until);
    }

    [Fact]
    public async Task A_pause_ends_by_itself_and_an_operator_can_lift_it_earlier()
    {
        var clock = new Clock(Day);
        var h = new TestHarness { Risk = new RiskOptions { StormThreshold = 3 }, Clock = clock };
        for (var i = 0; i < 3; i++) await h.Engine.DecideAsync(Get(), AliceUnscoped, Ct);
        Assert.Equal(RiskCodes.ErrorStorm, (await h.Engine.DecideAsync(Get(), Alice, Ct)).Reasons[0].Code);

        Assert.True(await h.RiskCounters.LiftAsync("invoice-assistant", "user:alice", Ct));
        Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(Get(), Alice, Ct)).Decision);

        clock.Now = Day.AddMinutes(10); // a new window: three more refusals pause again, and the pause runs out
        for (var i = 0; i < 3; i++) await h.Engine.DecideAsync(Get(), AliceUnscoped, Ct);
        Assert.Equal(RiskCodes.ErrorStorm, (await h.Engine.DecideAsync(Get(), Alice, Ct)).Reasons[0].Code);
        clock.Now = Day.AddMinutes(26);
        Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(Get(), Alice, Ct)).Decision);
    }

    [Fact]
    public async Task Exempt_agents_are_never_paused()
    {
        var h = new TestHarness { Risk = new RiskOptions { StormThreshold = 3, StormExempt = ["invoice-assistant"] }, Clock = new Clock(Day) };
        for (var i = 0; i < 6; i++) await h.Engine.DecideAsync(Get(), AliceUnscoped, Ct);
        Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(Get(), Alice, Ct)).Decision);
        Assert.Empty(h.Alerts.Sent);
    }

    [Fact]
    public async Task Failed_tool_calls_count_towards_a_storm()
    {
        var h = new TestHarness { Risk = new RiskOptions { StormThreshold = 3 }, Clock = new Clock(Day) };
        var agent = (await h.Registry.GetAgentAsync("invoice-assistant", Ct))!;
        for (var i = 0; i < 3; i++) await h.Monitor!.ToolFailedAsync(Tenancy.Default, agent, "user:alice", "invoices.get", "HTTP 503", Ct);

        var r = await h.Engine.DecideAsync(Get(), Alice, Ct);

        Assert.Equal(RiskCodes.ErrorStorm, r.Reasons[0].Code);
        Assert.Contains("invoices.get failed: HTTP 503", r.Reasons[0].Message);
    }

    [Theory]
    [InlineData("ARG.MAX", true)]
    [InlineData("FGA.RELATIONSHIP_MISSING", true)]
    [InlineData("LOOP.REPEATED", true)]
    [InlineData("FGA.UNAVAILABLE", false)]
    [InlineData("BUDGET.UNAVAILABLE", false)]
    [InlineData("CONSENT.REVOCATIONS_UNAVAILABLE", false)]
    [InlineData("ENGINE.STAGE_ERROR", false)]
    [InlineData("RISK.ERROR_STORM", false)]
    public void Only_refusals_that_say_something_about_the_agent_count(string code, bool counts) =>
        Assert.Equal(counts, RiskMonitor.IsAgentError([new Reason(code, "x")]));

    // ---------------- owner alerts at 80% ----------------

    [Fact]
    public async Task The_owner_is_told_once_when_a_limit_passes_80_percent()
    {
        var registry = LoadRegistry(tool: t => t.Id == "invoices.get" ? t with { Limits = new ToolLimits { RatePerMinute = 5 } } : t);
        var h = new TestHarness { Registry = registry, Clock = new Clock(Day) };

        for (var i = 0; i < 3; i++) await h.Engine.DecideAsync(Get(), Alice, Ct);
        Assert.Empty(h.Alerts.Sent);
        await h.Engine.DecideAsync(Get(), Alice, Ct); // 4 of 5
        await h.Engine.DecideAsync(Get(), Alice, Ct);

        var alert = Assert.Single(h.Alerts.Sent);
        Assert.Equal(("group:finance-engineering", "soft_limit"), (alert.Owner, alert.Kind));
        Assert.Contains("4 of 5 (BUDGET.RATE)", alert.Body);
    }

    // ---------------- baselines from the audit ----------------

    [Fact]
    public async Task Baselines_count_permitted_decisions_by_tool_hour_minute_and_amount()
    {
        var audit = new InMemoryAuditSink();
        var t0 = new DateTimeOffset(2026, 12, 1, 9, 0, 0, TimeSpan.Zero);
        AuditRecord Rec(int day, int minute, string tool, DecisionOutcome outcome = DecisionOutcome.Permit, decimal? amount = null, string id = "dec_") => new()
        {
            DecisionId = id + Guid.NewGuid().ToString("N"), Timestamp = t0.AddDays(day).AddMinutes(minute), Tenant = "contoso", Subject = "user:alice",
            Actors = ["agent:invoice-assistant"], Tool = tool, ArgumentsHash = "h", Decision = outcome,
            Risk = amount is null ? null : new RiskTrace(0, [], false, amount)
        };
        for (var i = 0; i < 6; i++) await audit.AppendAsync(Rec(0, 0, "invoices.get"), Ct);               // 6 in one minute
        await audit.AppendAsync(Rec(1, 0, "payments.pay", DecisionOutcome.PermitWithObligations, 100), Ct);
        await audit.AppendAsync(Rec(1, 61, "payments.pay", DecisionOutcome.PermitWithObligations, 300), Ct);
        await audit.AppendAsync(Rec(2, 0, "payments.pay", DecisionOutcome.Deny, 9000), Ct);                // refused: not usual
        await audit.AppendAsync(Rec(2, 1, "gateway.risk", id: "adm_") with { Kind = AuditKinds.Admin }, Ct);   // not a decision
        await audit.AppendAsync(Rec(20, 0, "invoices.get"), Ct);                                           // outside the window

        var b = Assert.Single(await audit.BaselinesAsync(t0, t0.AddDays(14), Ct));

        Assert.Equal(("invoice-assistant", 8L, 2), (b.Agent, b.Calls, b.ActiveDays));
        Assert.Equal(new Dictionary<string, long> { ["invoices.get"] = 6, ["payments.pay"] = 2 }, b.Tools);
        Assert.Equal((7L, 1L), (b.Hours[9], b.Hours[10]));
        Assert.Equal(5.5, b.PeakPerMinute, 2); // 95th percentile of [1, 1, 6]
        Assert.Equal(new AmountStats(2, 200, 290, 300), b.Amounts["payments.pay"]);
    }

    [Fact]
    public void Baselines_are_kept_per_tenant_and_agent()
    {
        AuditRecord Rec(int i, string tenant) => new()
        {
            DecisionId = $"dec_{tenant}{i}", Timestamp = Day.AddMinutes(-i), Tenant = tenant, Subject = "user:alice",
            Actors = ["agent:invoice-assistant"], Tool = tenant == "contoso" ? "invoices.get" : "ledger.read",
            ArgumentsHash = "h", Decision = DecisionOutcome.Permit, Reasons = []
        };
        var list = AuditBaselines.From([.. Enumerable.Range(0, 3).Select(i => Rec(i, "contoso")), Rec(9, "fabrikam")], Day.AddDays(-1), Day.AddDays(1));
        Assert.Equal([("contoso", 3L), ("fabrikam", 1L)], list.Select(b => (b.Tenant, b.Calls)));

        var baselines = new RiskBaselines(Options.Create(new RiskOptions()));
        baselines.Replace(list, Day);
        Assert.Equal(["invoices.get"], baselines.Get("invoice-assistant")!.Tools.Keys);
        Assert.Equal(["ledger.read"], baselines.Get("fabrikam", "invoice-assistant")!.Tools.Keys);
        Assert.Null(baselines.Get("northwind", "invoice-assistant"));
    }

    [Fact]
    public async Task Each_tenant_has_its_own_risk_counters_and_pauses()
    {
        var counters = new InMemoryRiskCounters();
        var fabrikam = counters.ForTenant("fabrikam");
        Assert.Same(counters, counters.ForTenant(Tenancy.Default));
        Assert.Same(fabrikam, counters.ForTenant("fabrikam").ForTenant("fabrikam"));

        await fabrikam.CountErrorAsync("invoice-assistant", "user:alice", Day, TimeSpan.FromMinutes(5), Ct);
        await fabrikam.PauseAsync(new RiskPause("invoice-assistant", "user:alice", "storm", Day, Day.AddMinutes(15)), Ct);
        var contoso = await counters.SnapshotAsync("invoice-assistant", "user:alice", Day, TimeSpan.FromMinutes(5), Ct);
        Assert.Equal((0L, (RiskPause?)null), (contoso.Errors, contoso.Pause));
        Assert.Empty(await counters.PausesAsync(Day, Ct));
        Assert.Single(await fabrikam.PausesAsync(Day, Ct));
    }

    [Fact]
    public async Task Revoking_an_agent_in_one_tenant_leaves_the_same_names_in_another_alone()
    {
        var revocations = new InMemoryTokenRevocations(new Clock(Day));
        await revocations.ForTenant("fabrikam").RevokeAsync("user:alice", "agent:invoice-assistant", Day, Ct);
        Assert.NotNull(await revocations.ForTenant("fabrikam").RevokedBeforeAsync("user:alice", "agent:invoice-assistant", Ct));
        Assert.Null(await revocations.RevokedBeforeAsync("user:alice", "agent:invoice-assistant", Ct));
        var contosoAlice = Delegated("alice", "invoice-assistant") with { IssuedAt = Day.AddMinutes(-1) };
        Assert.Null(await PrincipalStage.RevokedAsync(revocations, contosoAlice, Ct));
        Assert.Equal("agent:invoice-assistant", await PrincipalStage.RevokedAsync(revocations, contosoAlice with { TenantId = "fabrikam" }, Ct));
    }

    private sealed class BrokenCounters : IRiskCounters
    {
        private static Exception Down() => new IOException("redis down");
        public ValueTask<RiskSnapshot> SnapshotAsync(string agent, string subject, DateTimeOffset now, TimeSpan errorWindow, CancellationToken ct = default) => throw Down();
        public void CountCall(string agent, DateTimeOffset now) => throw Down();
        public ValueTask<long> CountErrorAsync(string agent, string subject, DateTimeOffset now, TimeSpan window, CancellationToken ct = default) => throw Down();
        public ValueTask<bool> PauseAsync(RiskPause pause, CancellationToken ct = default) => throw Down();
        public ValueTask<RiskPause?> GetPauseAsync(string agent, string subject, DateTimeOffset now, CancellationToken ct = default) => throw Down();
        public ValueTask<IReadOnlyList<RiskPause>> PausesAsync(DateTimeOffset now, CancellationToken ct = default) => throw Down();
        public ValueTask<bool> LiftAsync(string agent, string subject, CancellationToken ct = default) => throw Down();
        public ValueTask<bool> FirstTimeAsync(string key, TimeSpan ttl, CancellationToken ct = default) => throw Down();
    }
}
