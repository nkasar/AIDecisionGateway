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
        Assert.NotEmpty(Rules.ToolExpansions(Tool, Tool with { Http = Tool.Http! with { Path = "/y" } }));
        Assert.NotEmpty(Rules.ToolExpansions(Tool, Tool with { Enforcement = EnforcementMode.Shadow }));
        Assert.NotEmpty(Rules.ToolExpansions(Tool, Tool with { Approval = new ApprovalPolicy { Approvers = ["group:finance"] } }));
        Assert.NotEmpty(Rules.ToolExpansions(Tool, Tool with { Approval = new ApprovalPolicy { ExpiresAfterMinutes = 600 } }));
    }

    [Fact]
    public void Tool_edits_that_tighten_do_not()
    {
        Assert.Empty(Rules.ToolExpansions(Tool, Tool with { RiskTier = 3, Description = "clearer" }));
        Assert.Empty(Rules.ToolExpansions(Tool, Tool with { RequiredScopes = ["a.b", "c.d"] }));
        Assert.Empty(Rules.ToolExpansions(Tool, Tool with { Approval = new ApprovalPolicy { ExpiresAfterMinutes = 30 } }));
        Assert.Empty(Rules.ToolExpansions(Tool with { Enforcement = EnforcementMode.Shadow }, Tool));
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
}
