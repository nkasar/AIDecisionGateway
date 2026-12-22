using System.Text.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.Decision.Engine;
using DecisionGateway.Decision.Fga;
using DecisionGateway.Enforcement.Core;
using DecisionGateway.Sdk;
using OpenFga.Sdk.Model;
using static DecisionGateway.Decision.Engine.Tests.TestHarness;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>P2.6 Consent Center: per-tool consent, asking for it, task-bound consent and revoked tokens.</summary>
public sealed class ConsentTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const string CarolKb = "user:carol delegator delegation:support-copilot/kb.search";
    private static readonly DecisionRequest Search = Call("kb.search", new { query = "refund policy" });

    private static GatewayPrincipal Carol(DateTimeOffset? issuedAt = null, string? task = null) =>
        Delegated("carol", "support-copilot", "kb.search") with { IssuedAt = issuedAt, TaskId = task };

    [Fact]
    public async Task Without_consent_the_call_asks_for_it_with_a_link_to_the_consent_center()
    {
        var h = new TestHarness();
        h.Fga.Deny.Add(CarolKb);

        var r = await h.Engine.DecideAsync(Search with { RunId = "run-7" }, Carol(), Ct);

        Assert.Equal(DecisionOutcome.RequireConsent, r.Decision);
        Assert.Equal("CONSENT.REQUIRED", r.Reasons[0].Code);
        Assert.Equal(new ConsentNeeded("user:carol", "support-copilot", "kb.search", "run-7",
            "http://portal.test/#consent?agent=support-copilot&tool=kb.search&task=run-7"), r.Consent);
        Assert.Empty(r.Obligations);
        // The consent check carries the task, and is never cached (it depends on the time).
        var check = Assert.Single(h.Fga.Received, c => c.ToString() == CarolKb);
        Assert.Equal("run-7", check.Context!["current_task"]);
        Assert.False(check.Cacheable);
    }

    [Fact]
    public async Task Every_agent_in_a_chain_needs_the_users_consent()
    {
        // P3.5: support-copilot has alice's consent, invoice-assistant, which asked it, doesn't.
        var h = new TestHarness();
        h.Fga.Deny.Add("user:alice delegator delegation:invoice-assistant/invoices.get");
        var chain = Delegated("alice", "support-copilot", "invoices.read") with { Actors = ["agent:support-copilot", "agent:invoice-assistant"] };
        var call = Call("invoices.get", new { invoiceId = "INV-42" });

        var r = await h.Engine.DecideAsync(call, chain, Ct);
        Assert.Equal(DecisionOutcome.RequireConsent, r.Decision);
        Assert.Equal("invoice-assistant", r.Consent!.Agent);   // whom to allow, and what the link names
        Assert.Contains("agent=invoice-assistant", r.Consent.Url);
        Assert.Contains("agent:invoice-assistant", r.Reasons[0].Message);

        h.Fga.Deny.Clear();
        Assert.NotEqual(DecisionOutcome.RequireConsent, (await h.Engine.DecideAsync(call, chain, Ct)).Decision);
    }

    [Fact]
    public async Task The_task_comes_from_the_run_id_else_the_tokens_task()
    {
        var h = new TestHarness();
        await h.Engine.DecideAsync(Search, Carol(task: "tsk-1"), Ct);
        await h.Engine.DecideAsync(Search with { RunId = "run-2" }, Carol(task: "tsk-1"), Ct);
        await h.Engine.DecideAsync(Search, Carol(), Ct);

        Assert.Equal(["tsk-1", "run-2", ""], h.Fga.Received.Where(c => c.Relation == "delegator").Select(c => (string)c.Context!["current_task"]));
    }

    [Fact]
    public async Task Consent_is_only_asked_for_when_everything_else_allows_the_call()
    {
        var h = new TestHarness();
        h.Fga.Deny.Add(CarolKb);
        h.Fga.Deny.Add("user:carol allowed_user tool:kb.search");

        var r = await h.Engine.DecideAsync(Search, Carol(), Ct);

        Assert.Equal(DecisionOutcome.Deny, r.Decision);
        Assert.Equal("FGA.RELATIONSHIP_MISSING", r.Reasons[0].Code);
        Assert.Null(r.Consent);
    }

    [Fact]
    public async Task Consent_comes_before_step_up_and_approval()
    {
        var h = new TestHarness { StepUp = true };
        h.Fga.Deny.Add("user:alice delegator delegation:invoice-assistant/payments.pay");

        var r = await h.Engine.DecideAsync(Call("payments.pay", new { invoiceId = "INV-42", amount = 9000, currency = "USD" }),
            Delegated("alice", "invoice-assistant", "payments.pay", "invoices.read"), Ct);

        Assert.Equal(DecisionOutcome.RequireConsent, r.Decision);
        Assert.Null(r.StepUp);
        Assert.Null(r.ApprovalId);
        Assert.Contains(r.Reasons, x => x.Code == "CONSENT.REQUIRED");
        Assert.Contains(r.Reasons, x => x.Code == "STEPUP.REQUIRED");
    }

    [Fact]
    public async Task Shadow_mode_never_overrides_a_missing_consent()
    {
        var h = new TestHarness { Registry = LoadRegistry(tool: t => t.Id == "kb.search" ? t with { Enforcement = EnforcementMode.Shadow } : t) };
        h.Fga.Deny.Add(CarolKb);

        var r = await h.Engine.DecideAsync(Search, Carol(), Ct);

        Assert.Equal(DecisionOutcome.RequireConsent, r.Decision);
        Assert.Null(r.ShadowDecision);
    }

    [Fact]
    public async Task Tokens_issued_before_the_user_revoked_the_agent_are_refused()
    {
        var revoked = DateTimeOffset.UtcNow.AddMinutes(-1);
        var h = new TestHarness();
        await h.Revocations.RevokeAsync("user:carol", "agent:support-copilot", revoked, Ct);

        var old = await h.Engine.DecideAsync(Search, Carol(revoked.AddMinutes(-5)), Ct);
        var sameSecond = await h.Engine.DecideAsync(Search, Carol(revoked), Ct);
        var unknownAge = await h.Engine.DecideAsync(Search, Carol(), Ct);
        var fresh = await h.Engine.DecideAsync(Search, Carol(revoked.AddSeconds(2)), Ct);
        var otherUser = await h.Engine.DecideAsync(Search, Delegated("bob", "support-copilot", "kb.search") with { IssuedAt = revoked.AddMinutes(-5) }, Ct);

        Assert.Equal("CONSENT.TOKEN_REVOKED", Assert.Single(old.Reasons).Code);
        Assert.Equal(DecisionOutcome.Deny, sameSecond.Decision);
        Assert.Equal(DecisionOutcome.Deny, unknownAge.Decision);
        Assert.Equal(DecisionOutcome.Permit, fresh.Decision);
        Assert.Equal(DecisionOutcome.Permit, otherUser.Decision);
    }

    private sealed class UnreachableRevocations : ITokenRevocations
    {
        public ValueTask RevokeAsync(string user, string agent, DateTimeOffset before, CancellationToken ct = default) => throw new TimeoutException("redis is down");
        public ValueTask<DateTimeOffset?> RevokedBeforeAsync(string user, string agent, CancellationToken ct = default) => throw new TimeoutException("redis is down");
    }

    [Fact]
    public async Task Without_the_revocation_list_tier_2_tools_fail_closed_and_lower_tiers_carry_on()
    {
        // P3.7 (found by scripts/chaos.ps1): Redis down used to fail every delegated call with ENGINE.STAGE_ERROR.
        var h = new TestHarness { Revocations = new UnreachableRevocations() };
        var bob = Delegated("bob", "support-copilot", "kb.search", "tickets.write");

        var search = await h.Engine.DecideAsync(Search, bob, Ct);                                                    // tier 0
        var ticket = await h.Engine.DecideAsync(Call("tickets.create", new { queue = "support", title = "VPN down" }), bob, Ct);  // tier 2

        Assert.Equal(DecisionOutcome.Permit, search.Decision);
        Assert.Equal(DecisionOutcome.Deny, ticket.Decision);
        Assert.Equal("CONSENT.REVOCATIONS_UNAVAILABLE", Assert.Single(ticket.Reasons).Code);
        var visible = await new ToolVisibility(h.Registry, h.KillSwitch, h.Fga, TimeProvider.System, h.Revocations).VisibleToolsAsync(bob, Ct);
        Assert.Contains("kb.search", visible);                                                                      // listing goes on
    }

    [Fact]
    public async Task Revoked_tokens_are_forgotten_once_they_would_have_expired()
    {
        var clock = new ManualClock(DateTimeOffset.UtcNow);
        var store = new InMemoryTokenRevocations(clock, Microsoft.Extensions.Options.Options.Create(new ConsentOptions { RevokedTokenSeconds = 900 }));
        await store.RevokeAsync("user:carol", "agent:support-copilot", clock.Now, Ct);
        await store.RevokeAsync("user:carol", "agent:support-copilot", clock.Now.AddMinutes(-10), Ct); // an older one never wins

        Assert.Equal(clock.Now, await store.RevokedBeforeAsync("user:carol", "agent:support-copilot", Ct));
        clock.Advance(TimeSpan.FromMinutes(16));
        Assert.Null(await store.RevokedBeforeAsync("user:carol", "agent:support-copilot", Ct));
    }

    [Fact]
    public async Task Tools_without_consent_stay_visible_but_a_revoked_token_sees_none()
    {
        var h = new TestHarness();
        h.Fga.Deny.Add(CarolKb);
        var visibility = new ToolVisibility(h.Registry, h.KillSwitch, h.Fga, TimeProvider.System, h.Revocations);
        var issued = DateTimeOffset.UtcNow.AddMinutes(-1);

        Assert.Contains("kb.search", await visibility.VisibleToolsAsync(Carol(issued), Ct));
        Assert.DoesNotContain(h.Fga.Received, c => c.Relation == "delegator");

        await h.Revocations.RevokeAsync("user:carol", "agent:support-copilot", DateTimeOffset.UtcNow, Ct);
        Assert.Empty(await visibility.VisibleToolsAsync(Carol(issued), Ct));
    }

    [Fact]
    public async Task Proxies_answer_403_consent_required_and_the_sdk_tells_the_model_where_to_allow_it()
    {
        var h = new TestHarness();
        h.Fga.Deny.Add(CarolKb);
        var r = await h.Engine.DecideAsync(Search, Carol(), Ct);

        var stop = Outcomes.ForNonPermit(r)!;
        Assert.Equal((403, EnforcementResult.ConsentRequired), (stop.StatusCode, stop.Error));
        var body = JsonSerializer.Serialize(stop.Body, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        Assert.True(GatewayRefusal.TryParse(body, out var parsed));
        Assert.True(parsed.IsConsentRequired);
        Assert.Equal("http://portal.test/#consent?agent=support-copilot&tool=kb.search", parsed.Consent!.Url);

        var outcome = GatewayToolOutcome.From(parsed, "kb.search");
        Assert.Equal(GatewayToolOutcome.ConsentRequired, outcome.Status);
        Assert.Equal(parsed.Consent.Url, outcome.ConsentUrl);
        Assert.Contains("http://portal.test/#consent?agent=support-copilot&tool=kb.search", outcome.Guidance);

        Assert.True(GatewayRefusal.FromDecision(r)!.IsConsentRequired);
    }

    [Fact]
    public async Task No_portal_configured_means_no_link()
    {
        var h = new TestHarness { ConsentPortal = null };
        h.Fga.Deny.Add(CarolKb);
        var r = await h.Engine.DecideAsync(Search, Carol(), Ct);
        Assert.Null(r.Consent!.Url);
    }

    [Theory]
    [InlineData(ConsentKind.Standing, null, null)]
    [InlineData(ConsentKind.TimeBound, "2027-03-01T12:00:00Z", null)]
    [InlineData(ConsentKind.Task, "2026-12-11T09:00:00Z", "run-42")]
    public void A_consent_round_trips_through_its_tuple(ConsentKind kind, string? expires, string? task)
    {
        var granted = new DateTimeOffset(2026, 12, 10, 9, 0, 0, TimeSpan.Zero);
        var record = new ConsentRecord("user:alice", "invoice-assistant", "payments.pay", kind, granted,
            expires is null ? null : DateTimeOffset.Parse(expires), task, true);
        var context = FgaConsentStore.Context(record);
        Assert.Equal(kind == ConsentKind.Standing ? "9999-12-31T00:00:00Z" : expires, context["consent_expires"]);

        var key = new TupleKey("user:alice", "delegator", FgaConsentStore.Object("invoice-assistant", "payments.pay"),
            new RelationshipCondition("consent_valid", context));
        Assert.Equal(record, FgaConsentStore.Parse(key, granted.AddHours(1)));
        // In 2099 only the standing consent is still active.
        Assert.Equal(kind == ConsentKind.Standing, FgaConsentStore.Parse(key, new DateTimeOffset(2099, 1, 1, 0, 0, 0, TimeSpan.Zero))!.Active);
    }

    [Fact]
    public void Older_consent_tuples_and_other_tuples_are_read_sensibly()
    {
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero);
        var expired = FgaConsentStore.Parse(new TupleKey("user:carol", "delegator", "delegation:support-copilot/kb.search",
            new RelationshipCondition("consent_valid", new Dictionary<string, object> { ["consent_expires"] = "2020-01-01T00:00:00Z" })), now)!;
        Assert.Equal((ConsentKind.TimeBound, false, null), (expired.Kind, expired.Active, expired.Task));

        Assert.Null(FgaConsentStore.Parse(new TupleKey("agent:report-bot", "allowed_agent", "tool:kb.search"), now));
        Assert.Null(FgaConsentStore.Parse(new TupleKey("user:carol", "delegator", "delegation:no-tool"), now));
    }
}
