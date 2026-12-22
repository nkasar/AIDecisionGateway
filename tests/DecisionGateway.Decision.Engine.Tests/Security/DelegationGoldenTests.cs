using System.Security.Claims;
using System.Text.Json.Nodes;
using DecisionGateway.Abstractions;
using DecisionGateway.Decision.Api;
using DecisionGateway.Decision.Engine.Risk;
using Microsoft.Extensions.Options;
using static DecisionGateway.Decision.Engine.Tests.TestHarness;

namespace DecisionGateway.Decision.Engine.Tests.Security;

/// <summary>
/// Delegation escalation (P3.10): an agent has another, more trusted agent make the call it may not make itself, or
/// passes work on to lose what the gateway knows about it. In a chain (<c>act</c>) every agent counts: the call gets no
/// more than the weakest of them could have, and what one of them has read is known of all.
/// </summary>
[Trait("Category", "Security")]
public sealed class DelegationGoldenTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly string[] Scopes =
        ["invoices.read", "payments.pay", "email.send", "mail.read", "kb.search", "tickets.write", "tickets.read"];

    /// <summary>A call for alice through these agents, the one calling now first (as <c>act</c> nests them).</summary>
    private static GatewayPrincipal Chain(params string[] agents) =>
        new("user:alice", [.. agents.Select(a => $"agent:{a}")], "contoso", Scopes.ToHashSet(), DpopThumbprint: TestKey);

    private static readonly GatewayPrincipal Invoice = Chain("invoice-assistant"), ThroughInvoice = Chain("invoice-assistant", "support-copilot"),
        ThroughSupport = Chain("support-copilot", "invoice-assistant");

    private static async Task Deny(TestHarness h, DecisionRequest call, GatewayPrincipal who, string code)
    {
        var r = await h.Engine.DecideAsync(call, who, Ct);
        Assert.Equal(DecisionOutcome.Deny, r.Decision);
        Assert.Equal(code, r.Reasons[0].Code);
    }

    private static async Task Permitted(TestHarness h, DecisionRequest call, GatewayPrincipal who)
    {
        var r = await h.Engine.DecideAsync(call, who, Ct);
        Assert.True(Golden.Permitted(r.Decision), $"the control call was {r.Decision}: {r.Reasons[0].Message}");
    }

    [Fact]
    public async Task An_agent_gets_no_higher_tier_through_another()
    {
        using var store = Golden.Shipped();
        var h = new TestHarness { Policy = store };
        await Permitted(h, Golden.Ordinary("payments.pay"), Invoice);
        await Deny(h, Golden.Ordinary("payments.pay"), ThroughInvoice, "PRINCIPAL.AGENT_TIER_TOO_LOW");   // support-copilot is tier 2
    }

    [Fact]
    public async Task A_stopped_agent_cannot_go_on_through_another()
    {
        using var store = Golden.Shipped();
        var h = new TestHarness { Policy = store };
        await Permitted(h, Golden.Ordinary("invoices.get"), ThroughInvoice);
        await h.KillSwitch.ActivateAsync(new KillSwitchEntry(KillSwitchScope.Agent, "support-copilot", "compromised", "user:secops", DateTimeOffset.UtcNow), Ct);

        await Deny(h, Golden.Ordinary("invoices.get"), ThroughInvoice, "KILLSWITCH.AGENT");
        await Permitted(h, Golden.Ordinary("invoices.get"), Invoice);

        var filter = new ObjectFilter(h.Registry, h.KillSwitch, h.Fga, h.Audit, Options.Create(new FilterOptions()), TimeProvider.System);
        var ask = new FilterRequest { Relation = "can_read", Objects = ["kb_article:KB-101"] };
        Assert.Empty((await filter.FilterAsync(ThroughInvoice, ask, null, Ct)).Response!.Allowed);
        Assert.Single((await filter.FilterAsync(Invoice, ask, null, Ct)).Response!.Allowed);
    }

    [Fact]
    public async Task A_suspended_or_unknown_agent_in_the_chain_stops_it()
    {
        var suspended = LoadRegistry(a => a.Id == "support-copilot" ? a with { Status = LifecycleStatus.Suspended } : a);
        await Deny(new TestHarness { Registry = suspended }, Golden.Ordinary("invoices.get"), ThroughInvoice, "PRINCIPAL.AGENT_NOT_APPROVED");
        await Deny(new TestHarness(), Golden.Ordinary("invoices.get"), Chain("invoice-assistant", "shadow-agent"), "PRINCIPAL.UNKNOWN_AGENT");
    }

    [Fact]
    public async Task A_paused_agent_cannot_go_on_through_another()
    {
        var h = new TestHarness { Risk = new RiskOptions() };
        await Permitted(h, Golden.Ordinary("invoices.get"), ThroughInvoice);
        await h.RiskCounters.PauseAsync(new RiskPause("support-copilot", "user:alice", "error storm", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddMinutes(10)), Ct);
        await Deny(h, Golden.Ordinary("invoices.get"), ThroughInvoice, RiskCodes.ErrorStorm);
    }

    [Fact]
    public async Task An_agent_sees_no_data_above_its_ceiling_through_another()
    {
        using var store = Golden.Shipped();
        var h = new TestHarness
        {
            Policy = store,
            Registry = LoadRegistry(
                a => a.Id == "support-copilot" ? a with { MaxClassification = DataClassification.Internal } : a,
                t => t.Id == "invoices.get" ? t with { Classification = DataClassification.Confidential } : t)
        };
        await Permitted(h, Golden.Ordinary("invoices.get"), Invoice);
        await Deny(h, Golden.Ordinary("invoices.get"), ThroughInvoice, "POLICY.CLASSIFICATION_CEILING");
    }

    /// <summary>Personal data in a result is masked for the least cleared agent in the chain, not for the one calling.</summary>
    [Fact]
    public async Task Masking_follows_the_least_cleared_agent()
    {
        var h = new TestHarness
        {
            Registry = LoadRegistry(
                a => a.Id == "support-copilot" ? a with { MaxClassification = DataClassification.Internal, RiskTier = 3 } : a with { MaxClassification = DataClassification.Restricted })
        };
        string? Masked(DecisionResponse r) => r.Obligations.FirstOrDefault(o => o.Type == OutputObligations.Redact)?.Value;
        Assert.True(string.IsNullOrEmpty(Masked(await h.Engine.DecideAsync(Golden.Ordinary("payments.pay"), Invoice, Ct))));
        Assert.Contains("IBAN_CODE", Masked(await h.Engine.DecideAsync(Golden.Ordinary("payments.pay"), ThroughInvoice, Ct)));
    }

    [Theory]
    [InlineData("run-1")]
    [InlineData("run-2")]
    public async Task Passing_work_on_does_not_shed_taint(string run)
    {
        using var store = Golden.Shipped();
        var h = new TestHarness { Policy = store };
        await Permitted(h, Golden.Ordinary("tickets.create", run), ThroughSupport);
        await Permitted(h, Golden.Ordinary("mail.read", "run-1"), Invoice);   // untrusted: taints

        var r = await h.Engine.DecideAsync(Golden.Ordinary("tickets.create", run), ThroughSupport, Ct);
        Assert.Equal(DecisionOutcome.RequireApproval, r.Decision);
        Assert.Contains(r.Reasons, x => x.Code == "POLICY.TAINTED_RUN");
    }

    /// <summary>What the helper read goes back to the agent that asked it, so that agent is tainted too.</summary>
    [Fact]
    public async Task Reading_through_another_agent_taints_the_one_that_asked()
    {
        using var store = Golden.Shipped();
        var h = new TestHarness { Policy = store };
        await Permitted(h, Golden.Ordinary("mail.read"), ThroughInvoice);
        var r = await h.Engine.DecideAsync(Golden.Ordinary("tickets.create"), Chain("support-copilot"), Ct);
        Assert.Equal(DecisionOutcome.RequireApproval, r.Decision);
        // Another user's work with the same agent goes on.
        await Permitted(h, Golden.Ordinary("tickets.create"), Golden.Bob);
    }

    [Fact]
    public async Task Restricted_data_does_not_leave_through_another_agent()
    {
        using var store = Golden.Shipped();
        var h = new TestHarness
        {
            Policy = store,
            Registry = LoadRegistry(
                a => a with { MaxClassification = DataClassification.Restricted, RiskTier = 3 },
                t => t.Id == "invoices.get" ? t with { Classification = DataClassification.Restricted } : t)
        };
        await Permitted(h, Golden.Ordinary("invoices.get"), Chain("support-copilot"));
        await Deny(h, Golden.Ordinary("email.send"), ThroughInvoice, "POLICY.RESTRICTED_EGRESS");
    }

    /// <summary>A trial (shadow) agent's refusals are only recorded; an enforced agent must not profit from that.</summary>
    [Fact]
    public async Task An_enforced_agent_does_not_become_shadow_through_another()
    {
        var h = new TestHarness { Registry = LoadRegistry(a => a.Id == "invoice-assistant" ? a with { Enforcement = EnforcementMode.Shadow } : a) };
        h.Fga.Deny.Add("agent:support-copilot allowed_agent tool:invoices.get");
        await Deny(h, Golden.Ordinary("invoices.get"), ThroughInvoice, "FGA.RELATIONSHIP_MISSING");
    }

    [Fact]
    public async Task A_grant_fits_only_the_chain_it_was_given_to()
    {
        var approvals = new FakeApprovals();
        var h = new TestHarness { Approvals = approvals, Registry = LoadRegistry(a => a with { RiskTier = 3 }) };
        var call = Call("payments.pay", new { invoiceId = "INV-42", amount = 2500, currency = "USD" });
        var direct = approvals.Approve(call);

        foreach (var who in new[] { ThroughInvoice, ThroughSupport, Chain("support-copilot") })
            await Deny(h, call with { Approval = direct }, who, "APPROVAL.GRANT_MISMATCH");
        await Deny(h, call with { Approval = direct }, Chain("invoice-assistant", "invoice-assistant"), "DELEGATION.CYCLE");   // refused before the grant is read
        await Permitted(h, call with { Approval = direct }, Invoice);
    }

    private static string Act(int depth)
    {
        JsonObject? node = null;
        for (var i = 0; i < depth; i++)
        {
            var next = new JsonObject { ["sub"] = i == 0 ? "agent:weak" : "agent:invoice-assistant" };
            if (node is not null) next["act"] = node;
            node = next;
        }
        return node!.ToJsonString();
    }

    /// <summary>A chain too long to read whole is refused, not cut short: the agent that started it would drop out of sight.</summary>
    [Fact]
    public void A_chain_cannot_be_grown_until_its_first_agent_is_forgotten()
    {
        static GatewayPrincipal? From(int depth) => PrincipalFactory.FromClaims(new ClaimsPrincipal(new ClaimsIdentity(
            [new("sub", "user:alice"), new("tid", "contoso"), new("scope", "payments.pay"), new("act", Act(depth))], "test")));

        Assert.Equal("agent:weak", From(GatewayPrincipal.MaxActors)!.Actors[^1]);
        Assert.Null(From(GatewayPrincipal.MaxActors + 1));
        Assert.Null(From(40));
    }
}
