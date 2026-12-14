using System.Text.Json.Nodes;
using DecisionGateway.Abstractions;
using DecisionGateway.Policy;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using static DecisionGateway.Decision.Engine.Tests.TestHarness;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>P3.3: provenance (taint from untrusted tools and agent reports) and the classification a run has been given.</summary>
public sealed class RunProvenanceTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly GatewayPrincipal Erin = Delegated("erin", "invoice-assistant", "invoices.read", "payments.pay", "email.send", "mail.read");
    private static readonly GatewayPrincipal Alice = Delegated("alice", "invoice-assistant", "invoices.read", "payments.pay", "email.send", "mail.read");

    private static DecisionRequest InRun(DecisionRequest r, string run = "run-1") => r with { RunId = run };
    private static DecisionRequest ReadMail => InRun(Call("mail.read", new { messageId = "MSG-310" }));
    private static DecisionRequest Pay(decimal amount, string run = "run-1") => InRun(Call("payments.pay", new { invoiceId = "INV-42", amount, currency = "USD" }), run);
    private static DecisionRequest Mail(string to) => InRun(Call("email.send", new { to, subject = "Remittance" }));

    [Fact]
    public async Task Reading_untrusted_mail_makes_a_small_payment_wait_for_a_person_who_sees_why()
    {
        using var store = Shipped();
        var h = new TestHarness { Policy = store };
        Assert.Equal(DecisionOutcome.PermitWithObligations, (await h.Engine.DecideAsync(Pay(500), Erin, Ct)).Decision);

        // Reading the inbox is allowed: it changes nothing. Its results are untrusted, so the run is tainted.
        var read = await h.Engine.DecideAsync(ReadMail, Erin, Ct);
        Assert.Equal(DecisionOutcome.Permit, read.Decision);
        var state = await h.Ledger.GetAsync(RunKey.Of("contoso", Erin.Subject, Erin.Actors, "run-1"), Ct);
        Assert.Equal(["mail.read"], state.Sources);

        // The same payment, under every amount threshold, now needs approval; the reason names the source.
        var pay = await h.Engine.DecideAsync(Pay(500), Erin, Ct);
        Assert.Equal(DecisionOutcome.RequireApproval, pay.Decision);
        var reason = Assert.Single(pay.Reasons, r => r.Code == "POLICY.TAINTED_RUN");
        Assert.StartsWith("Context contains untrusted content from mail.read;", reason.Message);
        Assert.Equal(DecisionOutcome.RequireApproval, (await h.Engine.DecideAsync(Mail("ap@contoso.com"), Erin, Ct)).Decision);

        // Reading goes on; a new run id doesn't shed the taint; alice, with the same agent, is not affected.
        Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(InRun(Call("invoices.get", new { invoiceId = "INV-42" })), Erin, Ct)).Decision);
        Assert.Equal(DecisionOutcome.RequireApproval, (await h.Engine.DecideAsync(Pay(500, "run-2"), Erin, Ct)).Decision);
        Assert.Equal(DecisionOutcome.PermitWithObligations, (await h.Engine.DecideAsync(Pay(500), Alice, Ct)).Decision);

        // The policy input on the audit trail carries the run's state.
        var record = (await h.Audit.GetAsync(pay.DecisionId, Ct))!;
        var run = record.Policy!.Request.Context["run"]!;
        Assert.True((bool)run["tainted"]!);
        Assert.Equal(2, (int)run["maxClassification"]!);                    // payments.pay itself is Confidential
    }

    [Fact]
    public async Task Confidential_data_is_recorded_and_restricted_data_blocks_egress_for_the_run()
    {
        using var store = Shipped();
        var h = new TestHarness
        {
            Policy = store,
            Registry = LoadRegistry(
                a => a.Id == "invoice-assistant" ? a with { MaxClassification = DataClassification.Restricted } : a,
                t => t.Id == "invoices.get" ? t with { Classification = DataClassification.Restricted } : t)
        };
        var key = RunKey.Of("contoso", Alice.Subject, Alice.Actors, "run-1");

        Assert.Equal(DecisionOutcome.PermitWithObligations, (await h.Engine.DecideAsync(Mail("ap@contoso.com"), Alice, Ct)).Decision);
        Assert.Null((await h.Ledger.GetAsync(key, Ct)).MaxClassification);  // Internal is not recorded

        Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(InRun(Call("invoices.get", new { invoiceId = "INV-42" })), Alice, Ct)).Decision);
        var state = await h.Ledger.GetAsync(key, Ct);
        Assert.Equal(DataClassification.Restricted, state.MaxClassification);
        Assert.False(state.Tainted);

        var mail = await h.Engine.DecideAsync(Mail("ap@contoso.com"), Alice, Ct);
        Assert.Equal(DecisionOutcome.Deny, mail.Decision);
        Assert.Equal("POLICY.RESTRICTED_EGRESS", mail.Reasons[0].Code);
        // A tool that doesn't send data out is not affected, nor is another run of another user.
        Assert.Equal(DecisionOutcome.PermitWithObligations, (await h.Engine.DecideAsync(Pay(500), Alice, Ct)).Decision);
        Assert.Equal(DecisionOutcome.PermitWithObligations, (await h.Engine.DecideAsync(Mail("ap@contoso.com"), Erin, Ct)).Decision);
    }

    [Fact]
    public async Task Unmasked_PII_in_a_result_raises_the_runs_classification()
    {
        // support-copilot cleared for Restricted data: the card number is not masked, so the run has now seen Restricted data.
        var h = new TestHarness { Registry = LoadRegistry(a => a.Id == "support-copilot" ? a with { MaxClassification = DataClassification.Restricted } : a) };
        var bob = Delegated("bob", "support-copilot", "tickets.read");
        var read = await h.Engine.DecideAsync(InRun(Call("tickets.get", new { ticketId = "TCK-900" })), bob, Ct);
        var key = RunKey.Of("contoso", bob.Subject, bob.Actors, "run-1");
        Assert.Equal(DataClassification.Confidential, (await h.Ledger.GetAsync(key, Ct)).MaxClassification);

        var ticket = new JsonObject { ["ticket"] = new JsonObject { ["id"] = "TCK-900", ["body"] = "Refund to my card 4111 1111 1111 1111 please." } };
        var check = (await h.Output.CheckAsync(read.DecisionId, bob, "pep:proxy", new OutputCheckRequest { Content = ticket }, Ct)).Response!;

        Assert.Equal(OutputVerdict.Pass, check.Verdict);
        Assert.Equal(DataClassification.Restricted, (await h.Ledger.GetAsync(key, Ct)).MaxClassification);
    }

    [Fact]
    public async Task An_agent_can_report_content_it_read_and_cannot_clear_it()
    {
        using var store = Shipped();
        var h = new TestHarness { Policy = store };
        var reports = new RunReports(h.Ledger, h.Audit);

        var outcome = await reports.TaintAsync(Alice, new RunTaintRequest("web page fabrikam.example/pay"), "run-1", Ct);

        Assert.Equal(200, outcome.Status);
        Assert.Equal(["agent: web page fabrikam.example/pay"], outcome.State!.Sources);
        var pay = await h.Engine.DecideAsync(Pay(500), Alice, Ct);
        Assert.Equal(DecisionOutcome.RequireApproval, pay.Decision);
        Assert.Contains("agent: web page fabrikam.example/pay", pay.Reasons.Single(r => r.Code == "POLICY.TAINTED_RUN").Message);

        // On the audit trail; bad input is refused; a user without an agent has no run to taint.
        var audit = (await h.Audit.RecentAsync(5, Ct)).Single(r => r.Kind == AuditKinds.Run);
        Assert.Equal(AuditKinds.RunTool, audit.Tool);
        Assert.Equal("run-1", audit.RunId);
        Assert.Equal(400, (await reports.TaintAsync(Alice, new RunTaintRequest("<script>"), null, Ct)).Status);
        Assert.Equal(400, (await reports.TaintAsync(Alice, new RunTaintRequest("page", "run 1"), null, Ct)).Status);
        var user = new GatewayPrincipal("user:alice", [], "contoso", new HashSet<string>());
        Assert.Equal(403, (await reports.TaintAsync(user, new RunTaintRequest("page"), null, Ct)).Status);
    }

    [Fact]
    public async Task A_call_whose_provenance_cannot_be_recorded_is_denied()
    {
        var h = new TestHarness { Ledger = new BrokenLedger() };

        var read = await h.Engine.DecideAsync(ReadMail, Erin, Ct);
        Assert.Equal(DecisionOutcome.Deny, read.Decision);
        Assert.Equal("RUN.LEDGER_UNAVAILABLE", read.Reasons[0].Code);
        // Nothing to record for internal data from a trusted tool: such calls don't depend on the ledger.
        Assert.Equal(DecisionOutcome.PermitWithObligations, (await h.Engine.DecideAsync(Mail("ap@contoso.com"), Erin, Ct)).Decision);
    }

    [Fact]
    public async Task The_ledger_keeps_the_highest_classification_for_the_run_and_the_window()
    {
        var clock = new ManualClock();
        var ledger = new InMemoryRunLedger(Options.Create(new RunLedgerOptions()), clock);
        var run1 = RunKey.Of("contoso", "user:bob", ["agent:support-copilot"], "run-1");
        var run2 = run1 with { Run = "run-2" };

        await ledger.RaiseClassificationAsync(run1, DataClassification.Restricted, Ct);
        await ledger.RaiseClassificationAsync(run1, DataClassification.Confidential, Ct);
        var state = await ledger.GetAsync(run1, Ct);
        Assert.Equal(DataClassification.Restricted, state.MaxClassification);
        Assert.False(state.Tainted);
        Assert.Empty(state.Sources);
        Assert.Equal(DataClassification.Restricted, (await ledger.GetAsync(run2, Ct)).MaxClassification);

        clock.Advance(TimeSpan.FromMinutes(31));
        Assert.Equal(DataClassification.Restricted, (await ledger.GetAsync(run1, Ct)).MaxClassification);
        Assert.Equal(RunState.Clean, await ledger.GetAsync(run2, Ct));
    }

    private sealed class BrokenLedger : IRunLedger
    {
        public ValueTask MarkTaintedAsync(RunKey key, string source, CancellationToken ct = default) => throw new IOException("ledger down");
        public ValueTask RaiseClassificationAsync(RunKey key, DataClassification classification, CancellationToken ct = default) => throw new IOException("ledger down");
        public ValueTask<RunState> GetAsync(RunKey key, CancellationToken ct = default) => throw new IOException("ledger down");
    }

    private sealed class ManualClock : TimeProvider
    {
        private DateTimeOffset _now = new(2026, 12, 14, 10, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan by) => _now += by;
    }

    private static PolicyStore Shipped()
    {
        var store = new PolicyStore(Options.Create(new PolicyOptions { RequireSignature = false }), NullLogger<PolicyStore>.Instance, runtime: Cedar);
        Assert.True(store.Activate(PolicyBundle.FromDirectory(Path.Combine(AppContext.BaseDirectory, "policies", "cedar"), "test"), signed: false, "test").Ok);
        return store;
    }
}
