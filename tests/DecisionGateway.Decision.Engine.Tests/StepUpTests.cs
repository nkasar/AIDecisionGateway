using DecisionGateway.Abstractions;
using DecisionGateway.Enforcement.Core;
using static DecisionGateway.Decision.Engine.Tests.TestHarness;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>Step-up (P2.3, RFC 9470): tier-3 delegated calls need a recent MFA sign-in.</summary>
public sealed class StepUpTests
{
    private static readonly CancellationToken Ct = TestContext.Current.CancellationToken;
    private static readonly string[] PayScopes = ["payments.pay", "invoices.read"];
    private static readonly DateTimeOffset Now = new(2026, 12, 10, 9, 0, 0, TimeSpan.Zero);

    private sealed class FixedClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static TestHarness Harness(IApprovalGateway? approvals = null) => new() { StepUp = true, Clock = new FixedClock(), Approvals = approvals };

    private static GatewayPrincipal Alice(string? acr, TimeSpan? signedInAgo) =>
        Delegated("alice", "invoice-assistant", PayScopes) with { Acr = acr, AuthTime = signedInAgo is { } ago ? Now - ago : null };

    private static DecisionRequest Pay(decimal amount) => Call("payments.pay", new { invoiceId = "INV-42", amount, currency = "USD" });

    [Fact]
    public async Task A_password_sign_in_is_asked_to_step_up_with_acr_values_and_max_age()
    {
        var r = await Harness().Engine.DecideAsync(Pay(500), Alice("pwd", TimeSpan.FromMinutes(1)), Ct);

        Assert.Equal(DecisionOutcome.RequireStepUp, r.Decision);
        Assert.Equal("STEPUP.REQUIRED", r.Reasons[0].Code);
        Assert.Contains("signed in with pwd", r.Reasons[0].Message);
        Assert.Equal(new StepUpChallenge("mfa", 600), r.StepUp);
        Assert.Empty(r.Obligations);
    }

    [Fact]
    public async Task A_recent_mfa_sign_in_is_permitted()
    {
        var r = await Harness().Engine.DecideAsync(Pay(500), Alice("mfa", TimeSpan.FromMinutes(9)), Ct);
        Assert.Equal(DecisionOutcome.PermitWithObligations, r.Decision);
        Assert.Null(r.StepUp);
        Assert.Contains(r.Stages, s => s.Stage == "StepUp" && s.Detail!.StartsWith("mfa sign-in 540 s ago"));
    }

    [Theory]
    [InlineData("mfa", 11)]    // too long ago
    [InlineData("mfa", null)]  // sign-in time unknown: never counts as recent
    [InlineData(null, 1)]      // strength unknown
    [InlineData("mfa", -5)]    // sign-in time in the future
    public async Task Old_unknown_or_weak_sign_ins_must_step_up(string? acr, int? minutesAgo)
    {
        var r = await Harness().Engine.DecideAsync(Pay(500), Alice(acr, minutesAgo is { } m ? TimeSpan.FromMinutes(m) : null), Ct);
        Assert.Equal(DecisionOutcome.RequireStepUp, r.Decision);
    }

    [Fact]
    public async Task Lower_tiers_need_no_step_up_unless_the_tool_asks_for_it()
    {
        var h = Harness();
        var read = await h.Engine.DecideAsync(Call("invoices.get", new { invoiceId = "INV-42" }), Alice("pwd", TimeSpan.FromHours(3)), Ct);
        Assert.Equal(DecisionOutcome.Permit, read.Decision);

        var strict = new TestHarness
        {
            StepUp = true, Clock = new FixedClock(),
            Registry = LoadRegistry(tool: t => t.Id == "invoices.get" ? t with { StepUp = new StepUpPolicy { MaxAgeSeconds = 60 } } : t)
        };
        var r = await strict.Engine.DecideAsync(Call("invoices.get", new { invoiceId = "INV-42" }), Alice("mfa", TimeSpan.FromMinutes(2)), Ct);
        Assert.Equal((DecisionOutcome.RequireStepUp, new StepUpChallenge("mfa", 60)), (r.Decision, r.StepUp));
    }

    [Fact]
    public async Task A_tool_can_turn_step_up_off()
    {
        var h = new TestHarness
        {
            StepUp = true, Clock = new FixedClock(),
            Registry = LoadRegistry(tool: t => t.Id == "payments.pay" ? t with { StepUp = StepUpPolicy.Off } : t)
        };
        var r = await h.Engine.DecideAsync(Pay(500), Alice("pwd", TimeSpan.FromHours(1)), Ct);
        Assert.Equal(DecisionOutcome.PermitWithObligations, r.Decision);
    }

    [Fact]
    public async Task Autonomous_agents_have_no_user_to_step_up()
    {
        var h = new TestHarness
        {
            StepUp = true, Clock = new FixedClock(),
            Registry = LoadRegistry(tool: t => t.Id == "kb.search" ? t with { StepUp = new StepUpPolicy() } : t)
        };
        var r = await h.Engine.DecideAsync(Call("kb.search", new { query = "x" }), Autonomous("report-bot", "kb.search"), Ct);
        Assert.Equal(DecisionOutcome.Permit, r.Decision);
        Assert.Contains(r.Stages, s => s.Stage == "StepUp" && s.Detail!.Contains("autonomous"));
    }

    [Fact]
    public async Task Step_up_comes_before_approval_and_opens_no_approval_request()
    {
        var approvals = new FakeApprovals();
        var h = Harness(approvals);

        var weak = await h.Engine.DecideAsync(Pay(2500), Alice("pwd", TimeSpan.FromMinutes(1)), Ct);
        Assert.Equal(DecisionOutcome.RequireStepUp, weak.Decision);
        Assert.Null(weak.ApprovalId);
        Assert.Empty(approvals.Requests); // nobody is asked to approve a call the user hasn't confirmed

        var strong = await h.Engine.DecideAsync(Pay(2500), Alice("mfa", TimeSpan.FromMinutes(1)), Ct);
        Assert.Equal(DecisionOutcome.RequireApproval, strong.Decision);
        Assert.Single(approvals.Requests);
    }

    [Fact]
    public async Task An_approval_grant_does_not_replace_the_users_step_up()
    {
        var approvals = new FakeApprovals();
        var call = Pay(2500);
        var grant = approvals.Approve(call);
        var r = await Harness(approvals).Engine.DecideAsync(call with { Approval = grant }, Alice("pwd", TimeSpan.FromMinutes(1)), Ct);
        Assert.Equal(DecisionOutcome.RequireStepUp, r.Decision);
        Assert.Empty(approvals.Used); // not spent
    }

    // ---- Confirmation on the user's device (CIBA): step-up for a user who isn't at the screen ----

    [Fact]
    public async Task Asking_for_a_device_confirmation_opens_one_for_exactly_this_call()
    {
        var approvals = new FakeApprovals();
        var r = await Harness(approvals).Engine.DecideAsync(Pay(500) with { ConfirmOnDevice = true }, Alice("pwd", TimeSpan.FromMinutes(1)), Ct);

        Assert.Equal(DecisionOutcome.RequireStepUp, r.Decision);
        Assert.Equal("apr_1", r.ApprovalId);
        Assert.Equal(new StepUpChallenge("mfa", 600), r.StepUp);
        Assert.Contains(r.Reasons, x => x.Code == "STEPUP.CONFIRMATION_REQUESTED");
        var d = Assert.Single(approvals.Requests);
        Assert.Equal((ApprovalKind.Confirmation, "user:alice"), (d.Kind, d.Subject));
        Assert.Equal(["user:alice"], d.Policy.Approvers); // only the user answers it
        Assert.Equal(CanonicalJson.Hash(Pay(500).Arguments), d.ArgumentsHash);

        var plain = await Harness(approvals).Engine.DecideAsync(Pay(500), Alice("pwd", TimeSpan.FromMinutes(1)), Ct);
        Assert.Null(plain.ApprovalId); // nothing is sent to the device unless the agent asks
        Assert.Single(approvals.Requests);
    }

    [Fact]
    public async Task A_confirmation_grant_satisfies_step_up_for_that_call_once()
    {
        var approvals = new FakeApprovals();
        var h = Harness(approvals);
        var grant = approvals.Confirm(Pay(500));

        var r = await h.Engine.DecideAsync(Pay(500) with { Approval = grant }, Alice("pwd", TimeSpan.FromHours(2)), Ct);
        Assert.Equal(DecisionOutcome.PermitWithObligations, r.Decision);
        Assert.Contains(r.Reasons, x => x.Code == "STEPUP.CONFIRMED");
        Assert.Single(approvals.Used);

        var again = await h.Engine.DecideAsync(Pay(500) with { Approval = grant }, Alice("pwd", TimeSpan.FromHours(2)), Ct);
        Assert.Equal((DecisionOutcome.Deny, "APPROVAL.GRANT_USED"), (again.Decision, again.Reasons[0].Code));

        var other = await h.Engine.DecideAsync(Pay(600) with { Approval = approvals.Confirm(Pay(500)) }, Alice("pwd", null), Ct);
        Assert.Equal((DecisionOutcome.Deny, "APPROVAL.GRANT_MISMATCH"), (other.Decision, other.Reasons[0].Code));
    }

    [Fact]
    public async Task A_confirmation_is_not_an_approval_but_carries_step_up_into_the_approval_request()
    {
        var approvals = new FakeApprovals();
        var h = Harness(approvals);

        var r = await h.Engine.DecideAsync(Pay(2500) with { Approval = approvals.Confirm(Pay(2500)) }, Alice("pwd", null), Ct);
        Assert.Equal(DecisionOutcome.RequireApproval, r.Decision); // still needs a person
        Assert.Empty(approvals.Used);                                // the confirmation is not spent
        var d = Assert.Single(approvals.Requests);
        Assert.Equal((ApprovalKind.Approval, true), (d.Kind, d.StepUpMet));
    }

    [Fact]
    public async Task An_approval_requested_after_step_up_satisfies_it_however_long_the_approver_took()
    {
        var approvals = new FakeApprovals();
        var h = Harness(approvals);
        await h.Engine.DecideAsync(Pay(2500), Alice("mfa", TimeSpan.FromMinutes(1)), Ct);
        Assert.True(Assert.Single(approvals.Requests).StepUpMet);

        // The approver took an hour; the user's MFA sign-in is now too old, but the grant says step-up was met.
        var r = await h.Engine.DecideAsync(Pay(2500) with { Approval = approvals.Approve(Pay(2500), stepUp: true) }, Alice("mfa", TimeSpan.FromHours(1)), Ct);
        Assert.Equal(DecisionOutcome.PermitWithObligations, r.Decision);
        Assert.Contains(r.Stages, s => s.Stage == "ApprovalCheck" && s.Detail!.Contains("step-up was met"));
    }

    [Fact]
    public async Task Autonomous_agents_cannot_ask_a_device_and_a_failed_send_says_so()
    {
        var approvals = new FakeApprovals();
        var auto = new TestHarness
        {
            StepUp = true, Clock = new FixedClock(), Approvals = approvals,
            Registry = LoadRegistry(tool: t => t.Id == "kb.search" ? t with { StepUp = new StepUpPolicy() } : t)
        };
        var r = await auto.Engine.DecideAsync(Call("kb.search", new { query = "x" }) with { ConfirmOnDevice = true }, Autonomous("report-bot", "kb.search"), Ct);
        Assert.Equal(DecisionOutcome.Permit, r.Decision);
        Assert.Empty(approvals.Requests);

        approvals.Down = true;
        var down = await Harness(approvals).Engine.DecideAsync(Pay(500) with { ConfirmOnDevice = true }, Alice("pwd", null), Ct);
        Assert.Equal(DecisionOutcome.RequireStepUp, down.Decision);
        Assert.Null(down.ApprovalId);
        Assert.Contains(down.Reasons, x => x.Code == "STEPUP.CONFIRMATION_UNAVAILABLE");
        Assert.Contains("sign in again", Outcomes.ForNonPermit(down)!.Body!.ToString());
    }

    [Fact]
    public async Task A_deny_still_wins_over_step_up()
    {
        var h = Harness();
        h.Fga.Deny.Add("user:alice can_pay invoice:INV-42");
        var r = await h.Engine.DecideAsync(Pay(500), Alice("pwd", null), Ct);
        Assert.Equal(DecisionOutcome.Deny, r.Decision);
        Assert.Null(r.StepUp);
    }

    [Fact]
    public void Proxies_answer_401_with_the_rfc_9470_challenge()
    {
        var d = new DecisionResponse
        {
            DecisionId = "dec_1", Decision = DecisionOutcome.RequireStepUp, StepUp = new StepUpChallenge("mfa", 600),
            Reasons = [new Reason("STEPUP.REQUIRED", "payments.pay needs a mfa sign-in within 10 minutes.")]
        };
        var stop = Outcomes.ForNonPermit(d)!;
        Assert.Equal((401, "insufficient_user_authentication"), (stop.StatusCode, stop.Error));
        Assert.Equal("""Bearer error="insufficient_user_authentication", error_description="A stronger or more recent sign-in is required", acr_values="mfa", max_age=600""",
            stop.WwwAuthenticate);
        var body = System.Text.Json.JsonSerializer.SerializeToElement(stop.Body);
        Assert.Equal(("mfa", 600), (body.GetProperty("acr_values").GetString(), body.GetProperty("max_age").GetInt32()));
        Assert.Null(Outcomes.ForNonPermit(d with { Decision = DecisionOutcome.Deny, StepUp = null })!.WwwAuthenticate);
    }

    [Theory]
    [InlineData("pwd", new[] { "pwd" }, "pwd")]
    [InlineData("pwd", new[] { "pwd", "otp" }, "mfa")]   // Keycloak's password grant with a TOTP code
    [InlineData("mfa", new string[0], "mfa")]
    [InlineData(null, new[] { "hwk" }, "mfa")]
    [InlineData("1", new string[0], "pwd")]
    public void Identity_provider_sign_ins_map_to_gateway_levels(string? acr, string[] amr, string expected) =>
        Assert.Equal(expected, AuthStrength.FromIdp(acr, amr));
}
