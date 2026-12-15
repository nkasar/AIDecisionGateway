using DecisionGateway.Abstractions;
using Microsoft.Extensions.Options;
using static DecisionGateway.Decision.Engine.Tests.TestHarness;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>RAG filtering (P3.8): <c>POST /v1/filter</c> keeps the objects the user and every agent in the chain may see.</summary>
public sealed class FilterTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly string[] Articles = ["kb_article:KB-101", "kb_article:KB-204", "kb_article:KB-310", "kb_article:KB-400"];

    private static GatewayPrincipal Bob => Delegated("bob", "support-copilot") with { Groups = ["support"] };

    private static ObjectFilter Filter(TestHarness h, FilterOptions? options = null) =>
        new(h.Registry, h.KillSwitch, h.Fga, h.Audit, Options.Create(options ?? new FilterOptions()), TimeProvider.System, h.Revocations);

    private static FilterRequest Ask(params string[] objects) => new() { Relation = "can_read", Objects = objects, Tool = "kb.search" };

    [Fact]
    public async Task Keeps_what_the_user_and_the_agent_may_read_in_the_order_asked()
    {
        var h = new TestHarness();
        h.Fga.Deny.Add("user:bob can_read kb_article:KB-310");            // finance only
        h.Fga.Deny.Add("agent:support-copilot can_read kb_article:KB-400"); // people only

        var outcome = await Filter(h).FilterAsync(Bob, Ask(Articles), null, Ct);

        Assert.Equal(200, outcome.Status);
        var r = outcome.Response!;
        Assert.Equal(DecisionOutcome.Permit, r.Decision);
        Assert.Equal(["kb_article:KB-101", "kb_article:KB-204"], r.Allowed);
        Assert.Equal(2, r.Removed);
        // One batch: the agent and the user for each object, the user's groups from the token as contextual tuples.
        Assert.Equal(1, h.Fga.Calls);
        Assert.Equal(8, h.Fga.Received.Count);
        var userCheck = h.Fga.Received.First(c => c.User == "user:bob");
        Assert.Equal("group:support", Assert.Single(userCheck.ContextualTuples!).Object);
        Assert.All(h.Fga.Received, c => Assert.False(c.Cacheable));
    }

    [Fact]
    public async Task Is_audited_as_one_filter_decision_naming_what_was_removed()
    {
        var h = new TestHarness();
        h.Fga.Deny.Add("user:bob can_read kb_article:KB-310");

        var r = (await Filter(h).FilterAsync(Bob, Ask(Articles) with { RunId = "run-7" }, "pep:gateway-proxy", Ct)).Response!;

        var record = await h.Audit.GetAsync(r.DecisionId, Ct);
        Assert.NotNull(record);
        Assert.StartsWith("flt_", r.DecisionId);
        Assert.Equal(AuditKinds.Filter, record.Kind);
        Assert.Equal("kb.search", record.Tool);
        Assert.Equal("can_read on 4 kb_article", record.Resource);
        Assert.Equal("run-7", record.RunId);
        Assert.Equal("pep:gateway-proxy", record.EnforcementPoint);
        var reason = Assert.Single(record.Reasons);
        Assert.Equal("FILTER.APPLIED", reason.Code);
        Assert.Contains("Kept 3 of 4", reason.Message);
        Assert.Contains("kb_article:KB-310", reason.Message);
    }

    [Fact]
    public async Task Every_agent_in_the_chain_must_be_allowed()
    {
        var h = new TestHarness();
        h.Fga.Deny.Add("agent:report-bot can_read kb_article:KB-204");
        var chain = new GatewayPrincipal("user:bob", ["agent:support-copilot", "agent:report-bot"], "contoso", new HashSet<string>(),
            Groups: ["support"], DpopThumbprint: TestKey);

        var r = (await Filter(h).FilterAsync(chain, Ask("kb_article:KB-101", "kb_article:KB-204"), null, Ct)).Response!;

        Assert.Equal(["kb_article:KB-101"], r.Allowed);
        Assert.Contains(h.Fga.Received, c => c.User == "agent:report-bot");
        Assert.Contains(h.Fga.Received, c => c.User == "agent:support-copilot");
    }

    [Fact]
    public async Task An_autonomous_agent_is_checked_alone()
    {
        var h = new TestHarness();
        var r = (await Filter(h).FilterAsync(Autonomous("report-bot"), Ask("kb_article:KB-101"), null, Ct)).Response!;

        Assert.Equal(["kb_article:KB-101"], r.Allowed);
        Assert.Equal("agent:report-bot", Assert.Single(h.Fga.Received).User);
    }

    [Fact]
    public async Task Duplicates_are_checked_once_and_kept_as_asked()
    {
        var h = new TestHarness();
        var r = (await Filter(h).FilterAsync(Bob, Ask("kb_article:KB-101", "kb_article:KB-101"), null, Ct)).Response!;
        Assert.Equal(["kb_article:KB-101", "kb_article:KB-101"], r.Allowed);
        Assert.Equal(2, h.Fga.Received.Count);
    }

    [Theory]
    [InlineData(501, "invalid_objects")]
    [InlineData(0, "invalid_objects")]
    public async Task Takes_1_to_500_objects(int count, string error)
    {
        var h = new TestHarness();
        var objects = Enumerable.Range(1, count).Select(i => $"kb_article:KB-{i}").ToArray();
        var outcome = await Filter(h).FilterAsync(Bob, Ask(objects), null, Ct);
        Assert.Equal((400, error), (outcome.Status, outcome.Error));
        Assert.Equal(0, h.Fga.Calls);
    }

    [Theory]
    [InlineData("tool:payments.pay", "allowed_user", "relation_not_filterable")]   // not a filterable type: no probing of grants
    [InlineData("delegation:support-copilot/kb.search", "delegator", "relation_not_filterable")]
    [InlineData("kb_article:KB-101", "viewer", "relation_not_filterable")]        // a filterable type, another relation
    [InlineData("KB-101", "can_read", "invalid_objects")]                        // no type
    [InlineData("kb_article:KB 101", "can_read", "invalid_objects")]
    [InlineData("kb_article:*", "can_read", "invalid_objects")]
    [InlineData("kb_article:KB-101", "can read", "invalid_relation")]
    public async Task Only_listed_types_and_relations_can_be_filtered(string obj, string relation, string error)
    {
        var h = new TestHarness();
        var outcome = await Filter(h).FilterAsync(Bob, new FilterRequest { Relation = relation, Objects = [obj] }, null, Ct);
        Assert.Equal((400, error), (outcome.Status, outcome.Error));
        Assert.Equal(0, h.Fga.Calls);
    }

    [Fact]
    public async Task Configuration_adds_types()
    {
        var h = new TestHarness();
        var options = new FilterOptions();
        options.Relations["document"] = ["can_read", "can_quote"];
        var outcome = await Filter(h, options).FilterAsync(Bob, new FilterRequest { Relation = "can_quote", Objects = ["document:handbook"] }, null, Ct);
        Assert.Equal(["document:handbook"], outcome.Response!.Allowed);
    }

    [Fact]
    public async Task A_plain_user_token_is_refused()
    {
        var h = new TestHarness();
        var user = new GatewayPrincipal("user:bob", [], "contoso", new HashSet<string>());
        Assert.Equal(403, (await Filter(h).FilterAsync(user, Ask("kb_article:KB-101"), null, Ct)).Status);
    }

    [Fact]
    public async Task Fails_closed_when_the_checks_fail()
    {
        var h = new TestHarness();
        h.Fga.Fail = true;

        var outcome = await Filter(h).FilterAsync(Bob, Ask(Articles), null, Ct);

        Assert.Equal((503, "filter_unavailable"), (outcome.Status, outcome.Error));
        var record = Assert.Single(await h.Audit.RecentAsync(5, Ct));
        Assert.Equal((DecisionOutcome.Deny, "FGA.UNAVAILABLE"), (record.Decision, record.Reasons[0].Code));
    }

    [Fact]
    public async Task A_kill_switch_keeps_nothing()
    {
        var h = new TestHarness();
        await h.KillSwitch.ActivateAsync(new KillSwitchEntry(KillSwitchScope.Agent, "support-copilot", "incident 42", "user:secops", DateTimeOffset.UtcNow), Ct);

        var r = (await Filter(h).FilterAsync(Bob, Ask(Articles), null, Ct)).Response!;

        Assert.Equal(DecisionOutcome.Deny, r.Decision);
        Assert.Empty(r.Allowed);
        Assert.Equal(4, r.Removed);
        Assert.Equal("KILLSWITCH.AGENT", r.Reasons[0].Code);
        Assert.Equal(0, h.Fga.Calls);
        Assert.Equal(DecisionOutcome.Deny, (await h.Audit.GetAsync(r.DecisionId, Ct))!.Decision);
    }

    [Fact]
    public async Task A_suspended_agent_keeps_nothing()
    {
        var h = new TestHarness { Registry = LoadRegistry(a => a.Id == "support-copilot" ? a with { Status = LifecycleStatus.Suspended } : a) };
        var r = (await Filter(h).FilterAsync(Bob, Ask(Articles), null, Ct)).Response!;
        Assert.Equal(("PRINCIPAL.AGENT_NOT_APPROVED", 0), (r.Reasons[0].Code, r.Allowed.Count));
    }

    [Fact]
    public async Task A_delegated_agent_without_its_user_keeps_nothing()
    {
        var h = new TestHarness();
        var r = (await Filter(h).FilterAsync(Autonomous("support-copilot"), Ask(Articles), null, Ct)).Response!;
        Assert.Equal(("PRINCIPAL.DELEGATION_REQUIRED", 0), (r.Reasons[0].Code, r.Allowed.Count));
    }

    [Fact]
    public async Task A_revoked_token_keeps_nothing()
    {
        var h = new TestHarness();
        var bob = Bob with { IssuedAt = DateTimeOffset.UtcNow.AddMinutes(-5) };
        await h.Revocations.RevokeAsync("user:bob", "agent:support-copilot", DateTimeOffset.UtcNow, Ct);

        var r = (await Filter(h).FilterAsync(bob, Ask(Articles), null, Ct)).Response!;

        Assert.Equal(("CONSENT.TOKEN_REVOKED", 0), (r.Reasons[0].Code, r.Allowed.Count));
    }
}
