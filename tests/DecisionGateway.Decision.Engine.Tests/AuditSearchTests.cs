using DecisionGateway.Abstractions;
using DecisionGateway.Infrastructure.Audit;
using static DecisionGateway.Decision.Engine.Tests.TestHarness;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>Audit search and decision detail (P2.5), on the in-memory store; PostgreSQL runs the same cases in the integration tests.</summary>
public sealed class AuditSearchTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>alice through invoice-assistant (2 reads), bob through support-copilot (1 search), report-bot on its own (1 read).</summary>
    private static async Task<InMemoryAuditSink> FilledAsync()
    {
        var audit = new InMemoryAuditSink();
        var h = new TestHarness { Audit = audit };
        var alice = Delegated("alice", "invoice-assistant", "invoices.read");
        await h.Engine.DecideAsync(Call("invoices.get", new { invoiceId = "INV-1" }), alice, Ct);
        await h.Engine.DecideAsync(Call("invoices.get", new { invoiceId = "INV-2" }), alice, Ct);
        await h.Engine.DecideAsync(Call("kb.search", new { query = "vpn" }), Delegated("bob", "support-copilot", "kb.search"), Ct);
        await h.Engine.DecideAsync(Call("invoices.get", new { invoiceId = "INV-3" }), Autonomous("report-bot"), Ct); // no scope: denied
        return audit;
    }

    [Theory]
    [InlineData("invoice-assistant", null, null, null, 2)]
    [InlineData("agent:report-bot", null, null, null, 1)]      // an autonomous agent is its own subject
    [InlineData(null, "alice", null, null, 2)]                  // a bare user name means user:alice
    [InlineData(null, null, "invoices.get", null, 3)]
    [InlineData(null, null, "invoices.get", DecisionOutcome.Deny, 1)]
    [InlineData("support-copilot", "alice", null, null, 0)]
    public async Task Search_filters_by_agent_user_tool_and_outcome(string? agent, string? user, string? tool, DecisionOutcome? outcome, int expected)
    {
        var page = await (await FilledAsync()).SearchAsync(new AuditQuery { Agent = agent, Subject = user, Tool = tool, Outcome = outcome }, Ct);
        Assert.Equal(expected, page.Items.Count);
        Assert.Null(page.Next);
    }

    [Fact]
    public async Task Search_pages_newest_first_without_gaps_or_repeats()
    {
        var audit = await FilledAsync();
        var first = await audit.SearchAsync(new AuditQuery { Limit = 3 }, Ct);
        Assert.Equal([4L, 3, 2], first.Items.Select(r => r.Sequence));
        Assert.Equal(2, first.Next);
        var second = await audit.SearchAsync(new AuditQuery { Limit = 3, Before = first.Next }, Ct);
        Assert.Equal([1L], second.Items.Select(r => r.Sequence));
        Assert.Null(second.Next);
    }

    [Fact]
    public async Task Search_by_time_takes_from_inclusive_and_to_exclusive()
    {
        var audit = await FilledAsync();
        var all = (await audit.SearchAsync(new AuditQuery(), Ct)).Items;
        var at = all[^1].Timestamp;
        Assert.Equal(4, (await audit.SearchAsync(new AuditQuery { From = at }, Ct)).Items.Count);
        Assert.Empty((await audit.SearchAsync(new AuditQuery { To = at }, Ct)).Items);
    }

    [Fact]
    public async Task A_record_checks_against_its_neighbours_and_tampering_shows()
    {
        var audit = await FilledAsync();
        var middle = (await audit.SearchAsync(new AuditQuery { Before = 3, Limit = 1 }, Ct)).Items[0];
        var check = (await audit.CheckAsync(middle.DecisionId, Ct))!;
        Assert.Equal((2L, true, true, true, true), (check.Sequence, check.HashValid, check.LinkedToPrevious, check.LinkedToNext, check.Valid));

        var last = (await audit.SearchAsync(new AuditQuery { Limit = 1 }, Ct)).Items[0];
        Assert.Null((await audit.CheckAsync(last.DecisionId, Ct))!.LinkedToNext);  // nothing after it yet
        Assert.Null(await audit.CheckAsync("dec_unknown", Ct));

        Assert.Equal(DecisionOutcome.Permit, middle.Decision);
        var tampered = middle with { Decision = DecisionOutcome.Deny };
        var result = AuditHasher.Check(tampered, null, null, previousDropped: true);
        Assert.False(result.HashValid);
        Assert.False(result.Valid);
    }

    [Fact]
    public async Task Decisions_record_the_approval_they_opened_or_used_so_the_two_can_be_found_together()
    {
        var audit = new InMemoryAuditSink();
        var approvals = new FakeApprovals();
        var h = new TestHarness { Audit = audit, Approvals = approvals };
        var alice = Delegated("alice", "invoice-assistant", "payments.pay", "invoices.read");
        var pay = Call("payments.pay", new { invoiceId = "INV-42", amount = 2500, currency = "USD" });

        var held = await h.Engine.DecideAsync(pay, alice, Ct);
        Assert.Equal(DecisionOutcome.RequireApproval, held.Decision);
        var paid = await h.Engine.DecideAsync(pay with { Approval = approvals.Approve(pay) }, alice, Ct);
        Assert.Equal(DecisionOutcome.PermitWithObligations, paid.Decision);

        Assert.Equal("apr_1", (await audit.GetAsync(held.DecisionId, Ct))!.ApprovalId);  // opened it
        Assert.Equal("apr_1", (await audit.GetAsync(paid.DecisionId, Ct))!.ApprovalId);  // used its grant
        var both = await audit.SearchAsync(new AuditQuery { ApprovalId = "apr_1" }, Ct);
        Assert.Equal([paid.DecisionId, held.DecisionId], both.Items.Select(r => r.DecisionId));
        // A record without the new fields hashes as before (they are left out when null).
        Assert.DoesNotContain("approvalId", AuditHasher.Serialize((await audit.SearchAsync(new AuditQuery { Tool = "nothing" }, Ct)).Items.FirstOrDefault()
            ?? new AuditRecord { DecisionId = "d", Timestamp = default, Tenant = "t", Subject = "s", Tool = "x", ArgumentsHash = "h", Decision = DecisionOutcome.Deny }));
    }
}
