using System.Text.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.Enforcement.Core;
using DecisionGateway.Sdk;
using static DecisionGateway.Decision.Engine.Tests.TestHarness;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>A clock the test moves by hand.</summary>
public sealed class ManualClock(DateTimeOffset start) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = start;
    public override DateTimeOffset GetUtcNow() => Now;
    public void Advance(TimeSpan by) => Now += by;
}

/// <summary>A budget store that is down.</summary>
public sealed class FailingBudgetStore : IBudgetStore
{
    public ValueTask<BudgetResult> TryConsumeAsync(IReadOnlyList<BudgetCounter> counters, DateTimeOffset now, CancellationToken ct = default) =>
        throw new TimeoutException("redis down");
    public ValueTask ReleaseAsync(IReadOnlyList<BudgetCounter> counters, CancellationToken ct = default) => throw new TimeoutException("redis down");
}

public sealed class BudgetTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly GatewayPrincipal Alice = Delegated("alice", "invoice-assistant", "payments.pay", "invoices.read", "email.send");
    private static readonly GatewayPrincipal Bot = Autonomous("report-bot", "kb.search", "invoices.read");
    private static readonly DateTimeOffset Noon = new(2026, 12, 9, 12, 0, 10, TimeSpan.Zero);

    private static DecisionRequest Get(string id) => Call("invoices.get", new { invoiceId = id });
    private static DecisionRequest Pay(double amount, string id = "INV-42") => Call("payments.pay", new { invoiceId = id, amount, currency = "USD" });

    private static TestHarness With(Func<ToolDescriptor, ToolDescriptor>? tool = null, Func<AgentDescriptor, AgentDescriptor>? agent = null,
                                    TimeProvider? clock = null, IBudgetStore? store = null) => new()
    {
        Registry = LoadRegistry(agent, tool),
        Clock = clock ?? new ManualClock(Noon),
        Budgets = store ?? new InMemoryBudgetStore()
    };

    private static Func<ToolDescriptor, ToolDescriptor> Limit(string id, ToolLimits limits) => t => t.Id == id ? t with { Limits = limits } : t;
    private static Func<AgentDescriptor, AgentDescriptor> Limit(string id, AgentLimits limits) => a => a.Id == id ? a with { Limits = limits } : a;

    // ---- P3.5: chains ----

    [Fact]
    public async Task An_agent_cannot_get_past_its_own_limits_by_asking_another()
    {
        var h = With(agent: Limit("invoice-assistant", new AgentLimits { MaxCallsPerRun = 2 }));
        var direct = Delegated("alice", "invoice-assistant", "invoices.read") with { TaskId = "t1" };
        var asked = direct with { Actors = ["agent:support-copilot", "agent:invoice-assistant"] };

        Assert.True((await h.Engine.DecideAsync(Get("INV-42"), direct, Ct)).Decision is DecisionOutcome.Permit or DecisionOutcome.PermitWithObligations);
        // Another run id doesn't start a new budget: the task in the token counts too.
        Assert.True((await h.Engine.DecideAsync(Get("INV-42") with { RunId = "other" }, asked, Ct)).Decision is DecisionOutcome.Permit or DecisionOutcome.PermitWithObligations);
        var third = await h.Engine.DecideAsync(Get("INV-42") with { RunId = "another" }, asked, Ct);
        Assert.Equal(DecisionOutcome.Deny, third.Decision);
        Assert.Equal(BudgetCodes.Run, third.Reasons[0].Code);
        Assert.Contains("invoice-assistant", third.Reasons[0].Message);

        // support-copilot on its own is not held to them.
        Assert.NotEqual(DecisionOutcome.Deny, (await h.Engine.DecideAsync(Get("INV-42"), Delegated("alice", "support-copilot", "invoices.read") with { TaskId = "t1" }, Ct)).Decision);
    }

    [Fact]
    public void A_call_in_a_chain_is_charged_once_to_each_agent_and_once_to_the_tool()
    {
        var limits = new AgentLimits { RatePerMinute = 100, CostPerDayUsd = 50, CostPerRunUsd = 5 };
        var caller = new AgentDescriptor { Id = "support-copilot", Limits = limits };
        var ctx = new DecisionContext
        {
            Request = Pay(10), Principal = Alice with { TaskId = "t1" }, Now = Noon, Agent = caller,
            Chain = [caller, new AgentDescriptor { Id = "invoice-assistant", Limits = limits }],
            Tool = new ToolDescriptor { Id = "payments.pay", RiskTier = 3, Limits = new ToolLimits { CostUsd = 1, DailyQuota = 9 } }
        };
        var counters = BudgetStage.BuildCounters(ctx);
        Assert.Equal(counters.Count, counters.Select(c => c.Key).Distinct().Count());
        Assert.Equal(["arate:invoice-assistant:s", "cday:invoice-assistant:20261209", "crun:invoice-assistant:t1"], counters.Where(c => c.Agent == "invoice-assistant").Select(c => c.Key));
        Assert.Contains(counters, c => c.Key == "crun:support-copilot:t1" && c.Agent is null);
        Assert.Single(counters, c => c.Key.StartsWith("qd:"));
    }

    // ---- P3.9: tenants ----

    private static DecisionContext Ctx(GatewayPrincipal p, decimal? cost = null) => new()
    {
        Request = Pay(10), Principal = p, Now = Noon,
        Agent = new AgentDescriptor { Id = "invoice-assistant", Owner = "o", Limits = new AgentLimits { RatePerMinute = 100, CostPerDayUsd = 50 } },
        Tool = new ToolDescriptor { Id = "payments.pay", RiskTier = 3, Limits = new ToolLimits { CostUsd = cost ?? 1 } }
    };

    [Fact]
    public async Task Two_tenants_with_the_same_agent_and_user_names_never_share_a_counter()
    {
        var contoso = BudgetStage.BuildCounters(Ctx(Alice));
        var fabrikam = BudgetStage.BuildCounters(Ctx(Alice with { TenantId = "fabrikam" }));
        Assert.Contains(contoso, c => c.Key == "arate:invoice-assistant:s");       // the default tenant keeps its keys
        Assert.All(fabrikam, c => Assert.StartsWith("t:fabrikam:", c.Key));
        Assert.Empty(contoso.Select(c => c.Key).Intersect(fabrikam.Select(c => c.Key)));

        // fabrikam's agent at its limit doesn't hold up contoso's agent of the same name.
        var store = new InMemoryBudgetStore();
        var one = BudgetStage.BuildCounters(Ctx(Alice with { TenantId = "fabrikam" }, cost: 50));
        Assert.True((await store.TryConsumeAsync(one, Noon, Ct)).Allowed);
        Assert.False((await store.TryConsumeAsync(one, Noon, Ct)).Allowed);
        Assert.True((await store.TryConsumeAsync(BudgetStage.BuildCounters(Ctx(Alice, cost: 50)), Noon, Ct)).Allowed);
    }

    [Fact]
    public async Task A_tenant_has_limits_across_all_its_agents()
    {
        var limits = new TenantLimitOptions { Tenants = { ["fabrikam"] = new TenantLimits { RatePerMinute = 2, CostPerDayUsd = 100 } } };
        Assert.Null(limits.For("contoso"));
        var counters = BudgetStage.BuildCounters(Ctx(Alice with { TenantId = "fabrikam" }), limits.For("fabrikam"));
        Assert.Contains(counters, c => c.Key == "t:fabrikam:trate:s" && c.Limit == 2);
        Assert.Contains(counters, c => c.Key.StartsWith("t:fabrikam:tcday:", StringComparison.Ordinal) && c.Limit == 100_000_000);

        // Two agents of the tenant share the tenant's rate.
        var store = new InMemoryBudgetStore();
        var a = Ctx(Alice with { TenantId = "fabrikam" });
        var b = Ctx(Bot with { TenantId = "fabrikam" });
        b.Agent = b.Agent! with { Id = "report-bot" };
        Assert.True((await store.TryConsumeAsync(BudgetStage.BuildCounters(a, limits.For("fabrikam")), Noon, Ct)).Allowed);
        Assert.True((await store.TryConsumeAsync(BudgetStage.BuildCounters(b, limits.For("fabrikam")), Noon, Ct)).Allowed);
        var third = await store.TryConsumeAsync(BudgetStage.BuildCounters(a, limits.For("fabrikam")), Noon, Ct);
        Assert.Equal("t:fabrikam:trate:s", third.Exceeded?.Key);
        Assert.Contains("tenant fabrikam", third.Exceeded!.Label);
    }

    [Fact]
    public void Tools_get_tier_defaults_and_the_manifest_overrides_them()
    {
        Assert.Equal(600, ToolLimits.DefaultsFor(0).RatePerMinute);
        Assert.Equal(20, ToolLimits.DefaultsFor(3).RatePerMinute);
        var effective = ToolLimits.Effective(new ToolDescriptor { Id = "x", RiskTier = 3, Limits = new ToolLimits { RatePerMinute = 5, DailyQuota = 2 } });
        Assert.Equal((5, 2, 20), (effective.RatePerMinute!.Value, effective.DailyQuota!.Value, effective.LoopMaxRepeats!.Value));
    }

    [Fact]
    public async Task Over_the_rate_limit_is_refused_with_retry_after_and_other_users_are_not_affected()
    {
        var h = With(Limit("invoices.get", new ToolLimits { RatePerMinute = 3 }));
        for (var i = 0; i < 3; i++)
            Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(Get($"INV-{i}"), Alice, Ct)).Decision);

        var refused = await h.Engine.DecideAsync(Get("INV-9"), Alice, Ct);
        Assert.Equal(DecisionOutcome.Deny, refused.Decision);
        Assert.Equal(BudgetCodes.Rate, refused.Reasons[0].Code);
        Assert.Equal(60, refused.RetryAfterSeconds); // the first call, at 12:00:10, leaves the window at 12:01:10
        Assert.Contains(refused.Stages, s => s.Stage == "Budget" && s.Result == "deny");

        var bob = Delegated("bob", "invoice-assistant", "invoices.read");
        Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(Get("INV-9"), bob, Ct)).Decision);
    }

    [Fact]
    public async Task The_rate_window_slides_rather_than_resetting_at_the_minute()
    {
        var clock = new ManualClock(new DateTimeOffset(2026, 12, 9, 12, 0, 50, TimeSpan.Zero));
        var h = With(Limit("invoices.get", new ToolLimits { RatePerMinute = 4 }), clock: clock);
        for (var i = 0; i < 4; i++) await h.Engine.DecideAsync(Get($"INV-{i}"), Alice, Ct);

        clock.Advance(TimeSpan.FromSeconds(15)); // 12:01:05: a new minute, but all 4 calls were in the last 60 seconds
        Assert.Equal(BudgetCodes.Rate, (await h.Engine.DecideAsync(Get("INV-5"), Alice, Ct)).Reasons[0].Code);

        clock.Advance(TimeSpan.FromSeconds(46)); // 12:01:51: the 4 calls have left the window
        Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(Get("INV-6"), Alice, Ct)).Decision);
        Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(Get("INV-7"), Alice, Ct)).Decision);
    }

    [Fact]
    public async Task The_same_call_repeated_too_often_is_a_loop_but_different_arguments_are_not()
    {
        var h = With(Limit("invoices.get", new ToolLimits { LoopMaxRepeats = 3, LoopWindowSeconds = 60 }));
        for (var i = 0; i < 3; i++) await h.Engine.DecideAsync(Get("INV-42"), Alice, Ct);

        var loop = await h.Engine.DecideAsync(Get("INV-42"), Alice, Ct);
        Assert.Equal(BudgetCodes.Loop, loop.Reasons[0].Code);
        Assert.Contains("same invoices.get call", loop.Reasons[0].Message);
        Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(Get("INV-43"), Alice, Ct)).Decision);
    }

    [Fact]
    public async Task A_loop_across_a_minute_boundary_is_still_caught()
    {
        // 3 identical calls at 12:00:58 and the 4th at 12:01:03: all 4 fall within 60 seconds.
        var clock = new ManualClock(new DateTimeOffset(2026, 12, 9, 12, 0, 58, TimeSpan.Zero));
        var h = With(Limit("invoices.get", new ToolLimits { LoopMaxRepeats = 3, LoopWindowSeconds = 60 }), clock: clock);
        for (var i = 0; i < 3; i++)
            Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(Get("INV-42"), Alice, Ct)).Decision);

        clock.Advance(TimeSpan.FromSeconds(5));
        var loop = await h.Engine.DecideAsync(Get("INV-42"), Alice, Ct);
        Assert.Equal(BudgetCodes.Loop, loop.Reasons[0].Code);
        Assert.Equal(55, loop.RetryAfterSeconds); // the first of the 3 calls leaves the window at 12:01:58

        clock.Advance(TimeSpan.FromSeconds(55));
        Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(Get("INV-42"), Alice, Ct)).Decision);
    }

    [Fact]
    public async Task Quota_is_only_spent_by_permitted_calls()
    {
        var h = With(Limit("payments.pay", new ToolLimits { DailyQuota = 1, LoopMaxRepeats = 0 }));

        // Needs approval: not executed, so the quota is given back.
        Assert.Equal(DecisionOutcome.RequireApproval, (await h.Engine.DecideAsync(Pay(2500), Alice, Ct)).Decision);
        // Denied by FGA, before the Budget stage: never charged.
        h.Fga.Deny.Add("user:alice can_pay invoice:INV-7");
        Assert.Equal(DecisionOutcome.Deny, (await h.Engine.DecideAsync(Pay(100, "INV-7"), Alice, Ct)).Decision);

        Assert.Equal(DecisionOutcome.PermitWithObligations, (await h.Engine.DecideAsync(Pay(100), Alice, Ct)).Decision);
        var second = await h.Engine.DecideAsync(Pay(200), Alice, Ct);
        Assert.Equal(BudgetCodes.Quota, second.Reasons[0].Code);
        Assert.Equal((int)(Noon.Date.AddDays(1) - Noon.UtcDateTime).TotalSeconds, second.RetryAfterSeconds);
    }

    [Fact]
    public async Task A_call_denied_after_the_budget_stage_gets_its_quota_back()
    {
        var approvals = new FakeApprovals();
        var h = new TestHarness
        {
            Registry = LoadRegistry(tool: Limit("payments.pay", new ToolLimits { DailyQuota = 1 })),
            Clock = new ManualClock(Noon),
            Approvals = approvals
        };
        // A forged grant is refused by the approval check, which runs after Budget.
        var bad = await h.Engine.DecideAsync(Pay(2500) with { Approval = "not-a-grant" }, Alice, Ct);
        Assert.Equal("APPROVAL.INVALID_GRANT", bad.Reasons[0].Code);
        Assert.Equal(DecisionOutcome.PermitWithObligations, (await h.Engine.DecideAsync(Pay(100), Alice, Ct)).Decision);
    }

    [Fact]
    public async Task Cost_per_run_stops_a_run_and_a_new_run_starts_fresh()
    {
        var h = With(Limit("invoices.get", new ToolLimits { CostUsd = 0.40m }),
                     Limit("invoice-assistant", new AgentLimits { CostPerRunUsd = 1.00m }));
        var run1 = Get("INV-1") with { RunId = "run-1" };
        Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(run1, Alice, Ct)).Decision);
        Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(run1 with { Arguments = Get("INV-2").Arguments }, Alice, Ct)).Decision);

        var third = await h.Engine.DecideAsync(run1 with { Arguments = Get("INV-3").Arguments }, Alice, Ct);
        Assert.Equal(BudgetCodes.Cost, third.Reasons[0].Code);
        Assert.Contains("1.00 USD in one run", third.Reasons[0].Message);
        Assert.Null(third.RetryAfterSeconds); // waiting won't help this run

        Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(Get("INV-3") with { RunId = "run-2" }, Alice, Ct)).Decision);
    }

    [Fact]
    public async Task Cost_per_day_counts_across_runs_for_the_agent()
    {
        var h = With(Limit("invoices.get", new ToolLimits { CostUsd = 1m }),
                     Limit("invoice-assistant", new AgentLimits { CostPerDayUsd = 2m }));
        await h.Engine.DecideAsync(Get("INV-1") with { RunId = "a" }, Alice, Ct);
        await h.Engine.DecideAsync(Get("INV-2") with { RunId = "b" }, Delegated("bob", "invoice-assistant", "invoices.read"), Ct);
        var third = await h.Engine.DecideAsync(Get("INV-3") with { RunId = "c" }, Alice, Ct);
        Assert.Equal(BudgetCodes.Cost, third.Reasons[0].Code);
        Assert.NotNull(third.RetryAfterSeconds);
    }

    [Fact]
    public async Task Runs_are_limited_in_calls_and_minutes()
    {
        var clock = new ManualClock(Noon);
        var h = With(agent: Limit("invoice-assistant", new AgentLimits { MaxCallsPerRun = 2, MaxRunMinutes = 5 }), clock: clock);
        // Without a run id in the request, the token's task id is the run.
        var task = Alice with { TaskId = "task_1" };
        Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(Get("INV-1"), task, Ct)).Decision);
        Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(Get("INV-2"), task, Ct)).Decision);
        var third = await h.Engine.DecideAsync(Get("INV-3"), task, Ct);
        Assert.Equal((BudgetCodes.Run, (int?)null), (third.Reasons[0].Code, third.RetryAfterSeconds));

        var other = Alice with { TaskId = "task_2" };
        Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(Get("INV-1"), other, Ct)).Decision);
        clock.Advance(TimeSpan.FromMinutes(6));
        var late = await h.Engine.DecideAsync(Get("INV-2"), other, Ct);
        Assert.Equal(BudgetCodes.Run, late.Reasons[0].Code);
        Assert.Contains("5 minutes", late.Reasons[0].Message);
    }

    [Fact]
    public async Task When_the_store_is_down_low_tier_tools_use_a_local_limiter_and_high_tier_tools_fail_closed()
    {
        var h = With(Limit("invoices.get", new ToolLimits { RatePerMinute = 1 }), store: new FailingBudgetStore());

        Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(Get("INV-1"), Alice, Ct)).Decision);
        Assert.Equal(BudgetCodes.Rate, (await h.Engine.DecideAsync(Get("INV-2"), Alice, Ct)).Reasons[0].Code); // still limited, locally

        var pay = await h.Engine.DecideAsync(Pay(100), Alice, Ct);
        Assert.Equal((DecisionOutcome.Deny, BudgetCodes.Unavailable), (pay.Decision, pay.Reasons[0].Code));
        Assert.Null(pay.RetryAfterSeconds);
    }

    [Fact]
    public async Task Shadow_mode_lets_an_over_limit_call_through_and_records_it()
    {
        var h = With(t => t.Id == "kb.search" ? t with { Enforcement = EnforcementMode.Shadow, Limits = new ToolLimits { RatePerMinute = 1 } } : t);
        var search = Call("kb.search", new { query = "x" });
        await h.Engine.DecideAsync(search, Bot, Ct);
        var second = await h.Engine.DecideAsync(search, Bot, Ct);
        Assert.Equal((DecisionOutcome.Permit, DecisionOutcome.Deny), (second.Decision, second.ShadowDecision!.Value));
        Assert.Contains(second.Reasons, r => r.Code == BudgetCodes.Rate);
        Assert.Null(second.RetryAfterSeconds);
    }

    [Fact]
    public async Task The_proxy_answers_429_with_retry_after_and_the_sdk_reads_it()
    {
        var h = With(Limit("invoices.get", new ToolLimits { RatePerMinute = 1 }));
        await h.Engine.DecideAsync(Get("INV-1"), Alice, Ct);
        var refused = await h.Engine.DecideAsync(Get("INV-2"), Alice, Ct);

        var stop = Outcomes.ForNonPermit(refused)!;
        Assert.Equal((429, EnforcementResult.LimitExceeded), (stop.StatusCode, stop.Error));
        var body = JsonSerializer.Serialize(stop.Body, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        Assert.True(GatewayRefusal.TryParse(body, out var parsed));
        Assert.Equal((60, true, false), (parsed.RetryAfter!.Value, parsed.IsLimit, parsed.IsLoop));

        var outcome = GatewayToolOutcome.From(parsed, "invoices.get");
        Assert.Equal((GatewayToolOutcome.LimitExceeded, 60), (outcome.Status, outcome.RetryAfter!.Value));
        Assert.Contains("after 60 seconds", outcome.Guidance);

        var fromDecision = GatewayRefusal.FromDecision(refused)!;
        Assert.Equal((GatewayRefusal.LimitExceeded, 60), (fromDecision.Error, fromDecision.RetryAfter!.Value));
    }

    [Fact]
    public async Task A_store_failure_is_not_a_limit_and_is_reported_as_a_deny()
    {
        var h = With(store: new FailingBudgetStore());
        var pay = await h.Engine.DecideAsync(Pay(100), Alice, Ct);
        var stop = Outcomes.ForNonPermit(pay)!;
        Assert.Equal((403, "access_denied"), (stop.StatusCode, stop.Error));
        Assert.False(GatewayRefusal.FromDecision(pay)!.IsLimit);
    }

    [Fact]
    public async Task The_in_memory_store_charges_all_counters_or_none()
    {
        var store = new InMemoryBudgetStore();
        var end = Noon.AddMinutes(1);
        BudgetCounter A(long limit) => new("a", BudgetCodes.Quota, limit, 1, end, Refundable: true);
        BudgetCounter B(long limit) => new("b", BudgetCodes.Quota, limit, 1, end, Refundable: true);

        Assert.True((await store.TryConsumeAsync([A(5), B(1)], Noon, Ct)).Allowed);
        var refused = await store.TryConsumeAsync([A(5), B(1)], Noon, Ct);
        Assert.Equal("b", refused.Exceeded!.Key);
        var used = await store.TryConsumeAsync([A(5)], Noon, Ct);
        Assert.Equal([2L], used.Used); // the refused call did not charge "a"

        await store.ReleaseAsync([A(5)], Ct);
        Assert.Equal([2L], (await store.TryConsumeAsync([A(5)], Noon, Ct)).Used);
        Assert.Equal([1L], (await store.TryConsumeAsync([A(5)], end, Ct)).Used); // expired with its window
    }
}
