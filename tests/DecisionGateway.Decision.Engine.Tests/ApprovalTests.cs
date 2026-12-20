using System.Text.Json;
using DecisionGateway.Abstractions;
using static DecisionGateway.Decision.Engine.Tests.TestHarness;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>Approval service stand-in: grants are the strings "grant:N"; redeeming is single use.</summary>
public sealed class FakeApprovals : IApprovalGateway
{
    public List<ApprovalDraft> Requests { get; } = [];
    public Dictionary<string, ApprovalGrant> Grants { get; } = [];
    public HashSet<string> Used { get; } = [];
    public bool Down { get; set; }

    public Task<string> RequestAsync(ApprovalDraft draft, CancellationToken ct = default)
    {
        if (Down) throw new HttpRequestException("approvals down");
        Requests.Add(draft);
        return Task.FromResult($"apr_{Requests.Count}");
    }

    public Task<(ApprovalGrant? Grant, string? Error)> VerifyAsync(string grant, CancellationToken ct = default) =>
        Task.FromResult(Grants.TryGetValue(grant, out var g) ? (g, (string?)null) : ((ApprovalGrant?)null, "bad signature"));

    public Task<bool> RedeemAsync(ApprovalGrant grant, string decisionId, CancellationToken ct = default)
    {
        if (Down) throw new HttpRequestException("approvals down");
        return Task.FromResult(Used.Add(grant.Jti));
    }

    public Task<ApprovalStatusView?> GetForRequesterAsync(string approvalId, string tenant, string subject, string agent, CancellationToken ct = default) =>
        Task.FromResult<ApprovalStatusView?>(null);

    /// <summary>Issues a grant for exactly this call, as the approval service would after someone approved it.</summary>
    public string Approve(DecisionRequest call, string subject = "user:alice", string agent = "agent:invoice-assistant", bool stepUp = false, string tenant = "contoso")
    {
        var id = $"grant:{Grants.Count + 1}";
        Grants[id] = new ApprovalGrant($"apr_{Grants.Count + 1}", $"jti-{Grants.Count + 1}", tenant, call.Tool,
            CanonicalJson.Hash(call.Arguments), subject, [agent], DateTimeOffset.UtcNow.AddMinutes(15), StepUp: stepUp);
        return id;
    }

    /// <summary>Issues a confirmation grant, as the approval service would after the user confirmed on their device (CIBA).</summary>
    public string Confirm(DecisionRequest call, string subject = "user:alice", string agent = "agent:invoice-assistant")
    {
        var id = $"grant:{Grants.Count + 1}";
        Grants[id] = new ApprovalGrant($"apr_{Grants.Count + 1}", $"jti-{Grants.Count + 1}", "contoso", call.Tool,
            CanonicalJson.Hash(call.Arguments), subject, [agent], DateTimeOffset.UtcNow.AddMinutes(15), ApprovalKind.Confirmation, StepUp: true);
        return id;
    }
}

public sealed class ApprovalTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly string[] PayScopes = ["payments.pay", "invoices.read"];
    private static readonly GatewayPrincipal Alice = Delegated("alice", "invoice-assistant", PayScopes);
    private static DecisionRequest Pay(double amount) => Call("payments.pay", new { invoiceId = "INV-42", amount, currency = "USD" });

    [Fact]
    public async Task A_call_that_needs_approval_opens_a_request_for_exactly_that_call()
    {
        var approvals = new FakeApprovals();
        var r = await new TestHarness { Approvals = approvals }.Engine.DecideAsync(Pay(2500), Alice, Ct);

        Assert.Equal(DecisionOutcome.RequireApproval, r.Decision);
        Assert.Equal("apr_1", r.ApprovalId);
        var draft = Assert.Single(approvals.Requests);
        Assert.Equal(("payments.pay", "user:alice", "invoice-assistant", "group:finance-engineering"), (draft.Tool, draft.Subject, draft.Agent, draft.AgentOwner));
        Assert.Equal(["role:gateway.approver"], draft.Policy.Approvers); // from the tool manifest
        Assert.Equal(CanonicalJson.Hash(Pay(2500).Arguments), draft.ArgumentsHash);
        Assert.Equal(r.DecisionId, draft.DecisionId);
    }

    [Fact]
    public async Task A_valid_grant_permits_the_call_once()
    {
        var approvals = new FakeApprovals();
        var h = new TestHarness { Approvals = approvals };
        var grant = approvals.Approve(Pay(2500));

        var first = await h.Engine.DecideAsync(Pay(2500) with { Approval = grant }, Alice, Ct);
        Assert.Equal(DecisionOutcome.PermitWithObligations, first.Decision);
        Assert.Contains(first.Reasons, x => x.Code == "APPROVAL.GRANTED");
        Assert.Empty(approvals.Requests);

        var again = await h.Engine.DecideAsync(Pay(2500) with { Approval = grant }, Alice, Ct);
        Assert.Equal(DecisionOutcome.Deny, again.Decision);
        Assert.Equal("APPROVAL.GRANT_USED", again.Reasons[0].Code);
    }

    [Theory]
    [InlineData(4000, "alice", "invoice-assistant", "APPROVAL.GRANT_MISMATCH")] // different arguments
    [InlineData(2500, "bob", "invoice-assistant", "APPROVAL.GRANT_MISMATCH")]   // issued for someone else
    public async Task A_grant_only_fits_the_call_it_was_issued_for(double amount, string grantUser, string grantAgent, string code)
    {
        var approvals = new FakeApprovals();
        var grant = approvals.Approve(Pay(2500), $"user:{grantUser}", $"agent:{grantAgent}");
        var r = await new TestHarness { Approvals = approvals }.Engine.DecideAsync(Pay(amount) with { Approval = grant }, Alice, Ct);
        Assert.Equal(DecisionOutcome.Deny, r.Decision);
        Assert.Equal(code, r.Reasons[0].Code);
        Assert.Empty(approvals.Used);
    }

    [Fact]
    public async Task A_forged_grant_is_denied()
    {
        var r = await new TestHarness { Approvals = new FakeApprovals() }.Engine.DecideAsync(Pay(2500) with { Approval = "grant:forged" }, Alice, Ct);
        Assert.Equal(DecisionOutcome.Deny, r.Decision);
        Assert.Equal("APPROVAL.INVALID_GRANT", r.Reasons[0].Code);
    }

    [Fact]
    public async Task A_grant_never_overrides_a_deny()
    {
        var approvals = new FakeApprovals();
        var h = new TestHarness { Approvals = approvals };
        h.Fga.Deny.Add("user:alice can_pay invoice:INV-42");
        var r = await h.Engine.DecideAsync(Pay(2500) with { Approval = approvals.Approve(Pay(2500)) }, Alice, Ct);
        Assert.Equal(DecisionOutcome.Deny, r.Decision);
        Assert.Empty(approvals.Used);
    }

    [Fact]
    public async Task A_grant_on_a_call_that_needs_no_approval_is_ignored_and_not_spent()
    {
        var approvals = new FakeApprovals();
        var r = await new TestHarness { Approvals = approvals }.Engine.DecideAsync(Pay(500) with { Approval = approvals.Approve(Pay(500)) }, Alice, Ct);
        Assert.Equal(DecisionOutcome.PermitWithObligations, r.Decision);
        Assert.Empty(approvals.Used);
    }

    [Fact]
    public async Task Without_the_approval_service_grants_fail_closed_and_requests_still_stop()
    {
        var h = new TestHarness();
        var withGrant = await h.Engine.DecideAsync(Pay(2500) with { Approval = "grant:1" }, Alice, Ct);
        Assert.Equal(DecisionOutcome.Deny, withGrant.Decision);
        Assert.Equal("APPROVAL.UNAVAILABLE", withGrant.Reasons[0].Code);

        var plain = await h.Engine.DecideAsync(Pay(2500), Alice, Ct);
        Assert.Equal(DecisionOutcome.RequireApproval, plain.Decision);
        Assert.Null(plain.ApprovalId);
    }

    [Fact]
    public async Task When_redeeming_fails_the_call_is_denied()
    {
        var approvals = new FakeApprovals();
        var grant = approvals.Approve(Pay(2500));
        approvals.Down = true;
        var r = await new TestHarness { Approvals = approvals }.Engine.DecideAsync(Pay(2500) with { Approval = grant }, Alice, Ct);
        Assert.Equal(DecisionOutcome.Deny, r.Decision);
        Assert.Equal("APPROVAL.UNAVAILABLE", r.Reasons[0].Code);
    }

    [Fact]
    public void Canonical_hash_ignores_key_order_at_every_level()
    {
        Dictionary<string, JsonElement> Args(string json) => JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(json)!;
        Assert.Equal(CanonicalJson.Hash(Args("""{"a":1,"b":{"x":1,"y":[{"p":1,"q":2}]}}""")),
                     CanonicalJson.Hash(Args("""{"b":{"y":[{"q":2,"p":1}],"x":1},"a":1}""")));
        Assert.NotEqual(CanonicalJson.Hash(Args("""{"a":1}""")), CanonicalJson.Hash(Args("""{"a":2}""")));
    }
}
