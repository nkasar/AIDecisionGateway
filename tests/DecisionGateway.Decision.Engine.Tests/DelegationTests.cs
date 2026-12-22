using DecisionGateway.Abstractions;
using DecisionGateway.Decision.Fga;
using DecisionGateway.Infrastructure.Registry;
using Microsoft.Extensions.Options;
using static DecisionGateway.Decision.Engine.Tests.TestHarness;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>P3.5 delegation rules: who may ask whom (<c>can_delegate_to</c>) and how long a chain may grow.</summary>
public sealed class DelegationTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static GatewayPrincipal Chain(params string[] agents) =>
        new("user:alice", [.. agents.Select(a => "agent:" + a)], "contoso", new HashSet<string> { "invoices.read", "kb.search" }, DpopThumbprint: TestKey);

    private static DecisionRequest Invoice => Call("invoices.get", new { invoiceId = "INV-42" });

    [Fact]
    public async Task Each_hop_is_checked_the_agent_acting_now_against_the_one_that_asked()
    {
        var h = new TestHarness();
        var r = await h.Engine.DecideAsync(Invoice, Chain("support-copilot", "invoice-assistant"), Ct);

        Assert.NotEqual(DecisionOutcome.Deny, r.Decision);
        Assert.Contains(h.Fga.Received, c => c.ToString() == "agent:support-copilot can_delegate_to agent:invoice-assistant");
    }

    [Fact]
    public async Task A_hop_no_manifest_allows_is_refused_whatever_the_rest_allows()
    {
        var h = new TestHarness();
        h.Fga.Deny.Add("agent:invoice-assistant can_delegate_to agent:support-copilot");

        var r = await h.Engine.DecideAsync(Invoice, Chain("invoice-assistant", "support-copilot"), Ct);

        Assert.Equal(DecisionOutcome.Deny, r.Decision);
        Assert.Equal("DELEGATION.NOT_ALLOWED", r.Reasons[0].Code);
        Assert.Contains("agent:support-copilot may not ask agent:invoice-assistant", r.Reasons[0].Message);
    }

    [Theory]
    [InlineData("agent:report-bot")]   // the agent that asks may not read it
    [InlineData("agent:analytics")]    // nor the one asked
    public async Task An_autonomous_agent_gets_no_object_by_asking_one_that_may_have_it(string without)
    {
        // P3.5 slice 5: no user in the chain, so every agent in it needs the right to the object itself.
        var h = new TestHarness();
        var chain = Autonomous("report-bot", "invoices.read") with { Actors = ["agent:analytics"] };
        Assert.NotEqual(DecisionOutcome.Deny, (await h.Engine.DecideAsync(Invoice, chain, Ct)).Decision);

        h.Fga.Deny.Add($"{without} can_read invoice:INV-42");
        var r = await h.Engine.DecideAsync(Invoice, chain, Ct);
        Assert.Equal((DecisionOutcome.Deny, "FGA.RELATIONSHIP_MISSING"), (r.Decision, r.Reasons[0].Code));
        Assert.Contains(without, r.Reasons[0].Message);
    }

    [Fact]
    public async Task A_single_agent_has_no_hops()
    {
        var h = new TestHarness();
        await h.Engine.DecideAsync(Invoice, Delegated("alice", "invoice-assistant", "invoices.read"), Ct);
        Assert.DoesNotContain(h.Fga.Received, c => c.Relation == Delegation.Relation);
    }

    [Fact]
    public async Task An_agent_twice_in_a_chain_is_refused()
    {
        // Within the depth limit, and every hop allowed: asked back is still a loop (P3.5 slice 4).
        var r = await new TestHarness().Engine.DecideAsync(Invoice, Chain("invoice-assistant", "support-copilot", "invoice-assistant"), Ct);
        Assert.Equal("DELEGATION.CYCLE", Assert.Single(r.Reasons).Code);
    }

    [Fact]
    public async Task A_chain_longer_than_its_strictest_agent_allows_is_refused()
    {
        // Two hops: the default limit.
        var ok = await new TestHarness().Engine.DecideAsync(Invoice, Chain("support-copilot", "invoice-assistant", "report-bot"), Ct);
        Assert.NotEqual(DecisionOutcome.Deny, ok.Decision);

        var three = await new TestHarness().Engine.DecideAsync(Invoice, Chain("support-copilot", "invoice-assistant", "support-copilot", "invoice-assistant"), Ct);
        Assert.Equal("DELEGATION.TOO_DEEP", three.Reasons[0].Code);

        // One agent allowing fewer is enough, wherever it is in the chain.
        var strict = new TestHarness { Registry = LoadRegistry(agent: a => a.Id == "invoice-assistant" ? a with { MaxDelegationDepth = 0 } : a) };
        var r = await strict.Engine.DecideAsync(Invoice, Chain("support-copilot", "invoice-assistant"), Ct);
        Assert.Equal("DELEGATION.TOO_DEEP", r.Reasons[0].Code);
        Assert.Contains("invoice-assistant allows at most 0", r.Reasons[0].Message);
    }

    [Fact]
    public void The_depth_limit_is_the_smallest_in_the_chain()
    {
        AgentDescriptor A(string id, int? depth) => new() { Id = id, MaxDelegationDepth = depth };
        Assert.Null(Delegation.TooDeep([A("a", null)]));
        Assert.Null(Delegation.TooDeep([A("a", null), A("b", null), A("c", null)]));
        Assert.NotNull(Delegation.TooDeep([A("a", 5), A("b", 1), A("c", 5)]));
        Assert.Null(Delegation.TooDeep([A("a", 5), A("b", 3), A("c", 5), A("d", 9)]));
    }

    [Fact]
    public async Task Rag_filtering_refuses_a_hop_no_manifest_allows()
    {
        var h = new TestHarness();
        h.Fga.Deny.Add("agent:support-copilot can_delegate_to agent:report-bot");
        var filter = new ObjectFilter(h.Registry, h.KillSwitch, h.Fga, h.Audit, Options.Create(new FilterOptions()), TimeProvider.System);
        var chain = new GatewayPrincipal("user:bob", ["agent:support-copilot", "agent:report-bot"], "contoso", new HashSet<string>(),
            Groups: ["support"], DpopThumbprint: TestKey);

        var r = (await filter.FilterAsync(chain, new FilterRequest { Relation = "can_read", Objects = ["kb_article:KB-101"], Tool = "kb.search" }, null, Ct)).Response!;

        Assert.Equal(DecisionOutcome.Deny, r.Decision);
        Assert.Empty(r.Allowed);
        Assert.Equal("DELEGATION.NOT_ALLOWED", r.Reasons[0].Code);
    }

    [Fact]
    public void Manifests_own_the_delegation_tuples()
    {
        var agents = new List<AgentDescriptor>
        {
            new() { Id = "invoice-assistant", Status = LifecycleStatus.Approved, DelegatesTo = ["support-copilot"] },
            new() { Id = "support-copilot", Status = LifecycleStatus.Suspended, DelegatesTo = ["invoice-assistant"] }
        };
        var desired = GrantSync.Desired(agents);
        Assert.Equal([GrantSync.Grant.Delegation("invoice-assistant", "support-copilot")], desired);
        Assert.Equal(new GrantSync.Grant("agent:support-copilot", "can_delegate_to", "agent:invoice-assistant"), desired.Single());
        Assert.Equal("invoice-assistant", desired.Single().Agent);

        var stray = new GrantSync.Grant("agent:report-bot", "can_delegate_to", "agent:invoice-assistant");   // written by hand
        var (add, remove) = GrantSync.Diff(desired, new HashSet<GrantSync.Grant> { stray });
        Assert.Equal(desired.Single(), Assert.Single(add));
        Assert.Equal(stray, Assert.Single(remove));
    }

    [Fact]
    public void The_validator_refuses_delegation_rules_that_could_not_mean_anything()
    {
        var (agents, tools) = PolicyTests.Manifests();
        var bad = agents.Select(a => a.Id switch
        {
            "invoice-assistant" => a with { DelegatesTo = ["invoice-assistant", "nobody", "support-copilot", "support-copilot"] },
            "report-bot" => a with { MaxDelegationDepth = 10 },
            _ => a
        }).ToList();

        var errors = ManifestValidator.Validate(bad, tools, File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "policies", "fga", "model.json")),
            """[{ "user": "agent:support-copilot", "relation": "can_delegate_to", "object": "agent:report-bot" }]""");

        Assert.Contains(errors, e => e.Contains("names the agent itself"));
        Assert.Contains(errors, e => e.Contains("'nobody', which is not in the agent registry"));
        Assert.Contains(errors, e => e.Contains("'support-copilot' twice"));
        Assert.Contains(errors, e => e.Contains("maxDelegationDepth must be 0 to 9"));
        Assert.Contains(errors, e => e.Contains("delegation rules come from the agent manifests"));
    }
}
