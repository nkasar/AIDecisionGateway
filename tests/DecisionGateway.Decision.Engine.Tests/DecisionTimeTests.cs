using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using DecisionGateway.Abstractions;
using DecisionGateway.Decision.Engine;
using DecisionGateway.Decision.Fga;
using DecisionGateway.Infrastructure.Audit;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using static DecisionGateway.Decision.Engine.Tests.TestHarness;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>Services that take a call and never answer, not even when it is cancelled: the decision still comes in time.</summary>
public sealed class DecisionTimeTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const double Limit = 1.5;
    private static readonly GatewayPrincipal Alice = Delegated("alice", "support-copilot", "kb.search");
    private static readonly GatewayPrincipal Payer = Delegated("alice", "invoice-assistant", "payments.pay", "invoices.read");
    private static DecisionRequest Search => Call("kb.search", new { query = "x" });
    private static DecisionRequest Pay(double amount) => Call("payments.pay", new { invoiceId = "INV-42", amount, currency = "USD" });
    private static Task<T> Never<T>() => new TaskCompletionSource<T>().Task;

    private sealed class FrozenAudit : IAuditSink
    {
        public ValueTask<AuditRecord> AppendAsync(AuditRecord record, CancellationToken ct = default) => new(Never<AuditRecord>());
        public ValueTask<AuditRecord?> GetAsync(string decisionId, CancellationToken ct = default) => new(Never<AuditRecord?>());
        public ValueTask<IReadOnlyList<AuditRecord>> RecentAsync(int limit, CancellationToken ct = default) => throw new NotSupportedException();
        public ValueTask<AuditVerification> VerifyAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public ValueTask<AuditPage> SearchAsync(AuditQuery query, CancellationToken ct = default) => throw new NotSupportedException();
        public ValueTask<AuditRecordCheck?> CheckAsync(string decisionId, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class FrozenApprovals(FakeApprovals inner) : IApprovalGateway
    {
        public Task<string> RequestAsync(ApprovalDraft draft, CancellationToken ct = default) => Never<string>();
        public Task<(ApprovalGrant? Grant, string? Error)> VerifyAsync(string grant, CancellationToken ct = default) => inner.VerifyAsync(grant, ct);
        public Task<bool> RedeemAsync(ApprovalGrant grant, string decisionId, CancellationToken ct = default) => Never<bool>();
        public Task<bool> ReleaseAsync(ApprovalGrant grant, string decisionId, CancellationToken ct = default) => Never<bool>();
        public Task<ApprovalStatusView?> GetForRequesterAsync(string approvalId, string tenant, string subject, string agent, CancellationToken ct = default) => Never<ApprovalStatusView?>();
    }

    /// <summary>Charges calls, and freezes when asked to give the charge back.</summary>
    private sealed class FrozenRefunds : IBudgetStore
    {
        private readonly InMemoryBudgetStore _inner = new();
        public bool Asked { get; private set; }
        public ValueTask<BudgetResult> TryConsumeAsync(IReadOnlyList<BudgetCounter> counters, DateTimeOffset now, CancellationToken ct = default) => _inner.TryConsumeAsync(counters, now, ct);
        public ValueTask ReleaseAsync(IReadOnlyList<BudgetCounter> counters, CancellationToken ct = default) { Asked = true; return new(Never<bool>()); }
    }

    private static async Task<DecisionResponse> InTimeAsync(TestHarness h, DecisionRequest request, GatewayPrincipal who)
    {
        var clock = Stopwatch.StartNew();
        // The test's own limit is generous, for a busy machine; without the engine's, it would never end.
        var r = await h.Engine.DecideAsync(request, who, Ct).WaitAsync(TimeSpan.FromSeconds(20), Ct);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(Limit + 4), $"took {clock.Elapsed}");
        return r;
    }

    [Fact]
    public async Task A_check_that_never_answers_is_a_refusal_with_its_name_in_the_audit()
    {
        var audit = new InMemoryAuditSink();
        var h = new TestHarness { LimitSeconds = Limit, Audit = audit };
        h.Fga.Frozen = true;
        var r = await InTimeAsync(h, Search, Alice);
        Assert.Equal((DecisionOutcome.Deny, "ENGINE.TIMEOUT"), (r.Decision, r.Reasons[0].Code));
        Assert.Contains("Relationship", r.Reasons[0].Message);
        Assert.Equal("ENGINE.TIMEOUT", (await audit.GetAsync(r.DecisionId, Ct))!.Reasons[0].Code);
    }

    [Fact]
    public async Task Shadow_mode_does_not_let_a_timed_out_call_through()
    {
        var h = new TestHarness { LimitSeconds = Limit };
        h.Fga.Frozen = true;
        var r = await InTimeAsync(h, Call("analytics.query", new { query = "select 1" }), Delegated("bob", "support-copilot", "kb.search"));
        Assert.Equal((DecisionOutcome.Deny, "ENGINE.TIMEOUT"), (r.Decision, r.Reasons[0].Code));
    }

    [Fact]
    public async Task An_audit_store_that_never_answers_is_handled_like_one_that_is_down()
    {
        var h = new TestHarness { LimitSeconds = Limit, Audit = new FrozenAudit() };
        var low = InTimeAsync(h, Search, Alice);
        var high = InTimeAsync(h, Pay(10), Payer);
        Assert.Equal(DecisionOutcome.Permit, (await low).Decision);
        Assert.Equal("AUDIT.UNAVAILABLE", (await high).Reasons[0].Code);
        Assert.Equal(2, h.Backlog!.Waiting);
    }

    [Fact]
    public async Task An_audit_store_that_never_answers_costs_two_seconds_not_the_whole_limit()
    {
        // The load balancer asks another replica after 6 s, so a decision must be done well before, also after 3 s for OpenFGA.
        var clock = Stopwatch.StartNew();
        var r = await new TestHarness { LimitSeconds = 9, Audit = new FrozenAudit() }.Engine.DecideAsync(Pay(10), Payer, Ct);
        Assert.Equal("AUDIT.UNAVAILABLE", r.Reasons[0].Code);
        Assert.InRange(clock.Elapsed.TotalSeconds, 1.9, 4);
    }

    [Fact]
    public async Task An_approval_service_that_never_answers_refuses_the_grant_and_opens_no_request()
    {
        var approvals = new FakeApprovals();
        var h = new TestHarness { LimitSeconds = Limit, Approvals = new FrozenApprovals(approvals) };
        var spend = InTimeAsync(h, Pay(2500) with { Approval = approvals.Approve(Pay(2500)) }, Payer);
        var ask = InTimeAsync(h, Pay(3000), Payer);
        Assert.Equal((DecisionOutcome.Deny, "APPROVAL.UNAVAILABLE"), ((await spend).Decision, (await spend).Reasons[0].Code));
        Assert.Equal((DecisionOutcome.RequireApproval, "APPROVAL.UNAVAILABLE"), ((await ask).Decision, (await ask).Reasons[^1].Code));
    }

    [Fact]
    public async Task What_follows_the_decision_does_not_hold_it_up()
    {
        var budgets = new FrozenRefunds();
        var h = new TestHarness { LimitSeconds = Limit, Budgets = budgets };
        Assert.Equal(DecisionOutcome.RequireApproval, (await InTimeAsync(h, Pay(2500), Payer)).Decision);
        Assert.True(budgets.Asked);
    }

    [Fact]
    public async Task A_caller_that_goes_away_still_ends_the_decision()
    {
        using var caller = new CancellationTokenSource(100);
        var h = new TestHarness { LimitSeconds = 30 };
        h.Fga.Frozen = true;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => h.Engine.DecideAsync(Search, Alice, caller.Token).WaitAsync(TimeSpan.FromSeconds(20), Ct));
    }

    [Fact]
    public async Task An_openfga_that_never_answers_fails_its_checks_as_one_that_is_down()
    {
        using var silent = new TcpListener(IPAddress.Loopback, 0);   // takes connections, says nothing
        silent.Start();
        var state = new FgaState();
        state.Set("01ARZ3NDEKTSV4RRFFQ69G5FAV", "01ARZ3NDEKTSV4RRFFQ69G5FAV");
        var fga = new OpenFgaAuthorizer(new OpenFga.Sdk.Client.OpenFgaClient(new OpenFga.Sdk.Client.ClientConfiguration { ApiUrl = $"http://127.0.0.1:{((IPEndPoint)silent.LocalEndpoint).Port}" }),
            state, NullLogger<OpenFgaAuthorizer>.Instance, settings: Options.Create(new OpenFgaOptions { TimeoutSeconds = 0.5 }));
        var clock = Stopwatch.StartNew();
        var r = await fga.CheckAsync([new FgaCheck("agent:a", "allowed_agent", "tool:t")], FgaConsistency.HigherConsistency, Ct);
        Assert.False(r[0].Allowed);
        Assert.NotNull(r[0].Error);
        Assert.InRange(clock.Elapsed.TotalSeconds, 0.4, 5);
    }

    [Fact]
    public async Task A_permit_stored_too_late_to_count_gets_a_second_record_that_says_refused()
    {
        var store = new AuditBacklogTests.Store { LoseAnswer = true };
        var backlog = AuditBacklogTests.Backlog(store);
        var r = await new TestHarness { Audit = store, Backlog = backlog }.Engine.DecideAsync(Pay(10), Payer, Ct);
        Assert.Equal("AUDIT.UNAVAILABLE", r.Reasons[0].Code);
        store.LoseAnswer = false;
        Assert.True(await backlog.DrainAsync(Ct));
        var stored = (await store.RecentAsync(10, Ct)).OrderBy(x => x.Sequence).ToList();
        Assert.Equal([r.DecisionId, r.DecisionId + "_refused"], stored.Select(x => x.DecisionId));
        Assert.Equal((DecisionOutcome.Deny, "AUDIT.UNAVAILABLE"), (stored[1].Decision, stored[1].Reasons[0].Code));
    }
}
