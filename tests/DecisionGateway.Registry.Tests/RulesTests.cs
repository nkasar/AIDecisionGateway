using DecisionGateway.Abstractions;
using DecisionGateway.Registry.Api.Domain;

namespace DecisionGateway.Registry.Tests;

public sealed class RulesTests
{
    private static readonly AgentSpec Agent = new() { Owner = "group:x", RiskTier = 1, Autonomy = AgentAutonomy.Delegated };

    private static readonly ToolDescriptor Tool = new()
    {
        Id = "t.x", Owner = "group:x", RiskTier = 2, SideEffect = SideEffect.Reversible, RequiredScopes = ["a.b"],
        ArgumentRules = [new ArgumentRule { Argument = "amount", Type = "number", Max = 100 }],
        Http = new HttpBinding { Cluster = "c", Path = "/x", Audience = "tool:x" }
    };

    [Fact]
    public void Agent_edits_that_widen_access_need_review()
    {
        Assert.NotEmpty(Rules.AgentExpansions(Agent, Agent with { RiskTier = 2 }));
        Assert.NotEmpty(Rules.AgentExpansions(Agent, Agent with { Autonomy = AgentAutonomy.Autonomous }));
        Assert.NotEmpty(Rules.AgentExpansions(Agent, Agent with { Enforcement = EnforcementMode.Shadow }));
        // P2.8 and P2.7: turning DPoP off, or raising or removing the classification ceiling, is a loosening too.
        Assert.Equal(["DPoP no longer required"], Rules.AgentExpansions(Agent with { RiskTier = 2 }, Agent with { RiskTier = 2, RequireDpop = false }));
        Assert.Empty(Rules.AgentExpansions(Agent, Agent with { RequireDpop = true }));
        Assert.NotEmpty(Rules.AgentExpansions(Agent with { MaxClassification = DataClassification.Internal }, Agent with { MaxClassification = DataClassification.Confidential }));
        Assert.NotEmpty(Rules.AgentExpansions(Agent with { MaxClassification = DataClassification.Internal }, Agent));
        Assert.Empty(Rules.AgentExpansions(Agent with { MaxClassification = DataClassification.Internal }, Agent with { MaxClassification = DataClassification.Public }));
    }

    [Fact]
    public void Delegation_widened_needs_review_and_narrowed_does_not()
    {
        // P3.5: a new agent it may ask, or a longer chain, widens what can act for it.
        var asks = Agent with { DelegatesTo = ["support-copilot"] };
        Assert.Equal(["may now ask report-bot to act for it"], Rules.AgentExpansions(asks, asks with { DelegatesTo = ["report-bot", "support-copilot"] }));
        Assert.Equal(["delegation depth raised"], Rules.AgentExpansions(Agent, Agent with { MaxDelegationDepth = 3 }));
        Assert.NotEmpty(Rules.AgentExpansions(Agent with { MaxDelegationDepth = 1 }, Agent));   // unset is 2
        Assert.Empty(Rules.AgentExpansions(asks, Agent));
        Assert.Empty(Rules.AgentExpansions(Agent, Agent with { MaxDelegationDepth = 1 }));

        // Order and repeats don't make an edit.
        Assert.Equal(Agent with { DelegatesTo = ["b-agent", "a-agent"] }, Agent with { DelegatesTo = ["a-agent", "b-agent", "a-agent"] });
        Assert.NotEqual(Agent with { DelegatesTo = ["a-agent"] }, Agent);
    }

    [Fact]
    public void A_new_or_changed_agent_card_needs_review_and_removing_it_does_not()
    {
        // P3.5 slice 3: like an MCP pin, a card is text other agents' models read.
        const string pin1 = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
        const string pin2 = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
        var reachable = Agent with { A2a = new A2aBinding { Server = "agent-a", Pin = pin1 } };
        Assert.Equal(["now reachable by other agents (A2A)"], Rules.AgentExpansions(Agent, reachable));
        Assert.Equal(["A2A card pin changed"], Rules.AgentExpansions(reachable, reachable with { A2a = reachable.A2a! with { Pin = pin2 } }));
        Assert.Equal(["A2A binding changed"], Rules.AgentExpansions(reachable, reachable with { A2a = reachable.A2a! with { Server = "agent-b" } }));
        Assert.Empty(Rules.AgentExpansions(reachable, Agent));
        Assert.Equal(reachable, Agent with { A2a = new A2aBinding { Server = "agent-a", Pin = pin1 } });
    }

    [Fact]
    public void Agent_edits_that_narrow_access_do_not()
    {
        Assert.Empty(Rules.AgentExpansions(Agent, Agent with { RiskTier = 0, Description = "new text" }));
        Assert.Empty(Rules.AgentExpansions(Agent with { Enforcement = EnforcementMode.Shadow }, Agent));
    }

    [Fact]
    public void Tool_edits_that_widen_access_or_change_the_target_need_review()
    {
        Assert.NotEmpty(Rules.ToolExpansions(Tool, Tool with { RiskTier = 1 }));
        Assert.NotEmpty(Rules.ToolExpansions(Tool, Tool with { SideEffect = SideEffect.None }));
        Assert.NotEmpty(Rules.ToolExpansions(Tool, Tool with { RequiredScopes = [] }));
        Assert.NotEmpty(Rules.ToolExpansions(Tool, Tool with { ArgumentRules = [new ArgumentRule { Argument = "amount", Type = "number", Max = 1000 }] }));
        // P3.10: a total removed, raised or counted over fewer hours.
        ToolDescriptor Total(decimal? max, int? hours = null) => Tool with { ArgumentRules = [new ArgumentRule { Argument = "amount", Type = "number", Max = 100, MaxTotal = max, TotalHours = hours }] };
        Assert.NotEmpty(Rules.ToolExpansions(Total(1000), Total(null)));
        Assert.NotEmpty(Rules.ToolExpansions(Total(1000), Total(2000)));
        Assert.NotEmpty(Rules.ToolExpansions(Total(1000), Total(1000, 1)));
        Assert.Empty(Rules.ToolExpansions(Total(1000), Total(1000, 24)));   // 24 is what it already was
        Assert.NotEmpty(Rules.ToolExpansions(Tool, Tool with { Http = Tool.Http! with { Path = "/y" } }));
        Assert.NotEmpty(Rules.ToolExpansions(Tool, Tool with { Enforcement = EnforcementMode.Shadow }));
        Assert.NotEmpty(Rules.ToolExpansions(Tool, Tool with { Approval = new ApprovalPolicy { Approvers = ["group:finance"] } }));
        Assert.NotEmpty(Rules.ToolExpansions(Tool, Tool with { Approval = new ApprovalPolicy { ExpiresAfterMinutes = 600 } }));
        // P3.3: what feeds the run ledger and the information-flow policies.
        Assert.Equal(["results marked trusted (runs are no longer tainted by them)"], Rules.ToolExpansions(Tool with { OutputTrust = OutputTrust.Untrusted }, Tool));
        Assert.Equal(["no longer marked as sending data outside the company"], Rules.ToolExpansions(Tool with { ExternalEgress = true }, Tool));
        Assert.Equal(["classification lowered from Confidential"], Rules.ToolExpansions(Tool with { Classification = DataClassification.Confidential }, Tool with { Classification = DataClassification.Internal }));
        Assert.NotEmpty(Rules.ToolExpansions(Tool with { Classification = DataClassification.Confidential }, Tool));
    }

    [Fact]
    public void Tool_edits_that_tighten_do_not()
    {
        Assert.Empty(Rules.ToolExpansions(Tool, Tool with { RiskTier = 3, Description = "clearer" }));
        Assert.Empty(Rules.ToolExpansions(Tool, Tool with { RequiredScopes = ["a.b", "c.d"] }));
        Assert.Empty(Rules.ToolExpansions(Tool, Tool with { Approval = new ApprovalPolicy { ExpiresAfterMinutes = 30 } }));
        Assert.Empty(Rules.ToolExpansions(Tool with { Enforcement = EnforcementMode.Shadow }, Tool));
        Assert.Empty(Rules.ToolExpansions(Tool, Tool with { OutputTrust = OutputTrust.Untrusted, ExternalEgress = true, Classification = DataClassification.Restricted }));
        // Same rule as a new instance (arrays compare by content).
        Assert.Empty(Rules.ToolExpansions(Tool, Tool with { ArgumentRules = [new ArgumentRule { Argument = "amount", Type = "number", Max = 100 }] }));
    }

    [Fact]
    public void Turning_off_weakening_or_lengthening_step_up_needs_review_and_tightening_does_not()
    {
        var t3 = Tool with { RiskTier = 3 }; // tier 3: MFA within 600 s by default
        Assert.NotEmpty(Rules.ToolExpansions(t3, t3 with { StepUp = StepUpPolicy.Off }));
        Assert.NotEmpty(Rules.ToolExpansions(t3, t3 with { StepUp = new StepUpPolicy { Acr = "pwd" } }));
        Assert.NotEmpty(Rules.ToolExpansions(t3, t3 with { StepUp = new StepUpPolicy { MaxAgeSeconds = 3600 } }));
        Assert.Empty(Rules.ToolExpansions(t3, t3 with { StepUp = new StepUpPolicy { MaxAgeSeconds = 300 } }));
        Assert.Empty(Rules.ToolExpansions(Tool, Tool with { StepUp = new StepUpPolicy() })); // adding step-up to a lower tier
    }

    [Fact]
    public void Raising_removing_or_cheapening_limits_needs_review_and_tightening_does_not()
    {
        var limited = Tool with { Limits = new ToolLimits { RatePerMinute = 10, DailyQuota = 5, CostUsd = 0.10m } };
        Assert.NotEmpty(Rules.ToolExpansions(limited, limited with { Limits = limited.Limits! with { RatePerMinute = 20 } }));
        Assert.NotEmpty(Rules.ToolExpansions(limited, limited with { Limits = limited.Limits! with { DailyQuota = null } }));
        Assert.NotEmpty(Rules.ToolExpansions(limited, limited with { Limits = limited.Limits! with { CostUsd = 0.01m } }));
        Assert.NotEmpty(Rules.ToolExpansions(Tool, Tool with { Limits = new ToolLimits { LoopMaxRepeats = 0 } })); // loop detection off
        Assert.Empty(Rules.ToolExpansions(limited, limited with { Limits = limited.Limits! with { RatePerMinute = 5, MonthlyQuota = 50 } }));
        Assert.Empty(Rules.ToolExpansions(Tool, Tool with { Limits = new ToolLimits { RatePerMinute = 60 } })); // the tier 2 default, written out

        var agent = Agent with { Limits = new AgentLimits { CostPerRunUsd = 1m, MaxCallsPerRun = 10 } };
        Assert.NotEmpty(Rules.AgentExpansions(agent, agent with { Limits = agent.Limits! with { MaxCallsPerRun = 0 } }));
        Assert.NotEmpty(Rules.AgentExpansions(agent, agent with { Limits = null }));
        Assert.Empty(Rules.AgentExpansions(agent, agent with { Limits = agent.Limits! with { CostPerRunUsd = 0.5m, MaxRunMinutes = 30 } }));
        Assert.Empty(Rules.AgentExpansions(Agent, agent)); // adding limits
    }

    [Theory]
    [InlineData(LifecycleStatus.Approved, true, LifecycleStatus.PendingReview)]
    [InlineData(LifecycleStatus.Suspended, true, LifecycleStatus.PendingReview)]
    [InlineData(LifecycleStatus.Approved, false, LifecycleStatus.Approved)]
    [InlineData(LifecycleStatus.Draft, true, LifecycleStatus.Draft)]
    public void Expanding_edits_send_live_items_back_to_review(LifecycleStatus before, bool expands, LifecycleStatus after) =>
        Assert.Equal(after, Rules.AfterEdit(before, expands));

    // ---------------- guardrails (P3.1) ----------------

    private static ToolDescriptor Guarded(params GuardrailUse[] input) => Tool with { Guardrails = new ToolGuardrails { Input = input } };

    private static GuardrailUse Use(string provider, GuardrailMode mode = GuardrailMode.Enforce, string[]? args = null, string? settings = null) => new()
    {
        Provider = provider, Mode = mode, Arguments = args ?? [],
        Settings = settings is null ? null : System.Text.Json.JsonDocument.Parse(settings).RootElement.Clone()
    };

    [Fact]
    public void Guardrail_edits_that_check_less_need_review()
    {
        var both = Guarded(Use("secrets"), Use("schema", settings: """{ "schema": { "maxLength": 10 } }"""));

        Assert.Equal(["input guardrail schema removed"], Rules.ToolExpansions(both, Guarded(Use("secrets"))));
        Assert.Equal(["input guardrail secrets removed"], Rules.ToolExpansions(Guarded(Use("secrets")), Tool));
        Assert.Equal(["input guardrail secrets relaxed to Shadow"], Rules.ToolExpansions(Guarded(Use("secrets")), Guarded(Use("secrets", GuardrailMode.Shadow))));
        Assert.Equal(["input guardrail secrets checks fewer arguments"], Rules.ToolExpansions(Guarded(Use("secrets")), Guarded(Use("secrets", args: ["body"]))));
        Assert.Equal(["input guardrail secrets checks fewer arguments"],
            Rules.ToolExpansions(Guarded(Use("secrets", args: ["body", "subject"])), Guarded(Use("secrets", args: ["body"]))));
        Assert.Equal(["input guardrail schema settings changed"],
            Rules.ToolExpansions(both, Guarded(Use("secrets"), Use("schema", settings: """{ "schema": { "maxLength": 20 } }"""))));
        var output = Tool with { Guardrails = new ToolGuardrails { Output = [Use("secrets")] } };
        Assert.Equal(["output guardrail secrets removed"], Rules.ToolExpansions(output, Tool));
    }

    [Fact]
    public void Guardrail_edits_that_check_more_do_not()
    {
        var one = Guarded(Use("secrets", GuardrailMode.Shadow, args: ["body"]));

        Assert.Empty(Rules.ToolExpansions(Tool, one));                                                     // added
        Assert.Empty(Rules.ToolExpansions(one, Guarded(Use("secrets", args: ["body"]))));                  // Shadow to Enforce
        Assert.Empty(Rules.ToolExpansions(one, Guarded(Use("secrets", GuardrailMode.Shadow))));            // all arguments
        Assert.Empty(Rules.ToolExpansions(one, Guarded(Use("secrets", GuardrailMode.Shadow, args: ["body"]), Use("schema", settings: "{}"))));
        // Same settings written differently (key order, spacing) are the same settings.
        Assert.Empty(Rules.ToolExpansions(Guarded(Use("schema", settings: """{"schema":{"a":1,"b":2}}""")), Guarded(Use("schema", settings: """{ "schema": { "b": 2, "a": 1 } }"""))));
    }
}
