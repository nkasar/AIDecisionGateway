using DecisionGateway.Abstractions;
using DecisionGateway.Infrastructure.Audit;
using static DecisionGateway.Decision.Engine.Tests.TestHarness;

namespace DecisionGateway.Decision.Engine.Tests;

public sealed class DecisionEngineTests
{
    private static readonly CancellationToken Ct = TestContext.Current.CancellationToken;
    private static readonly string[] PayScopes = ["payments.pay", "invoices.read"];

    [Fact]
    public async Task Small_payment_by_delegated_agent_is_permitted_with_obligations()
    {
        var h = new TestHarness();
        var r = await h.Engine.DecideAsync(Call("payments.pay", new { invoiceId = "INV-42", amount = 500, currency = "USD" }),
            Delegated("alice", "invoice-assistant", PayScopes), Ct);

        Assert.Equal(DecisionOutcome.PermitWithObligations, r.Decision);
        Assert.Contains(r.Obligations, o => o.Type == "downstream.token.ttl");
        Assert.Equal("invoice:INV-42", r.Resource);

        // The intersection: agent grant, consent, user grant and the user's right on this invoice (with amount).
        Assert.Contains(h.Fga.Received, c => c.ToString() == "agent:invoice-assistant allowed_agent tool:payments.pay");
        Assert.Contains(h.Fga.Received, c => c.ToString() == "user:alice delegator delegation:invoice-assistant/payments.pay" && c.Context!.ContainsKey("current_time") && (string)c.Context["current_task"] == "");
        Assert.Contains(h.Fga.Received, c => c.ToString() == "user:alice allowed_user tool:payments.pay");
        var resourceCheck = Assert.Single(h.Fga.Received, c => c.ToString() == "user:alice can_pay invoice:INV-42");
        Assert.Equal(500d, resourceCheck.Context!["amount"]);
    }

    [Fact]
    public async Task Payment_over_threshold_requires_approval()
    {
        var r = await new TestHarness().Engine.DecideAsync(Call("payments.pay", new { invoiceId = "INV-42", amount = 1200, currency = "USD" }),
            Delegated("alice", "invoice-assistant", PayScopes), Ct);
        Assert.Equal(DecisionOutcome.RequireApproval, r.Decision);
        Assert.Equal("ARGUMENT.APPROVAL_REQUIRED", r.Reasons[0].Code);
    }

    [Fact]
    public async Task Payment_over_hard_limit_is_denied_even_though_it_also_needs_approval()
    {
        var r = await new TestHarness().Engine.DecideAsync(Call("payments.pay", new { invoiceId = "INV-42", amount = 30000, currency = "USD" }),
            Delegated("alice", "invoice-assistant", PayScopes), Ct);
        Assert.Equal(DecisionOutcome.Deny, r.Decision);
        Assert.Equal("ARGUMENT.RULE_VIOLATION", r.Reasons[0].Code);
    }

    [Fact]
    public async Task Missing_relationship_is_denied()
    {
        var h = new TestHarness();
        h.Fga.Deny.Add("user:bob can_pay invoice:INV-42");
        var r = await h.Engine.DecideAsync(Call("payments.pay", new { invoiceId = "INV-42", amount = 100, currency = "USD" }),
            Delegated("bob", "invoice-assistant", PayScopes), Ct);
        Assert.Equal(DecisionOutcome.Deny, r.Decision);
        Assert.Equal("FGA.RELATIONSHIP_MISSING", r.Reasons[0].Code);
    }

    [Fact]
    public async Task Fga_outage_fails_closed()
    {
        var h = new TestHarness();
        h.Fga.Fail = true;
        var r = await h.Engine.DecideAsync(Call("invoices.get", new { invoiceId = "INV-42" }),
            Delegated("alice", "invoice-assistant", "invoices.read"), Ct);
        Assert.Equal(DecisionOutcome.Deny, r.Decision);
        Assert.Equal("FGA.UNAVAILABLE", r.Reasons[0].Code);
    }

    [Fact]
    public async Task Missing_scope_is_denied_before_fga_is_called()
    {
        var h = new TestHarness();
        var r = await h.Engine.DecideAsync(Call("payments.pay", new { invoiceId = "INV-42", amount = 10, currency = "USD" }),
            Delegated("alice", "invoice-assistant", "invoices.read"), Ct);
        Assert.Equal("SCOPE.INSUFFICIENT", r.Reasons[0].Code);
        Assert.Equal(0, h.Fga.Calls);
    }

    [Fact]
    public async Task Low_tier_agent_cannot_use_high_tier_tool()
    {
        var r = await new TestHarness().Engine.DecideAsync(Call("payments.pay", new { invoiceId = "INV-42", amount = 10, currency = "USD" }),
            Autonomous("report-bot", "payments.pay"), Ct);
        Assert.Equal("PRINCIPAL.AGENT_TIER_TOO_LOW", r.Reasons[0].Code);
    }

    [Fact]
    public async Task Autonomous_agent_reads_with_its_own_identity()
    {
        var h = new TestHarness();
        var r = await h.Engine.DecideAsync(Call("invoices.get", new { invoiceId = "INV-42" }), Autonomous("report-bot", "invoices.read"), Ct);
        Assert.Equal(DecisionOutcome.Permit, r.Decision);
        Assert.Contains(h.Fga.Received, c => c.ToString() == "agent:report-bot can_read invoice:INV-42" && c.Cacheable);
        Assert.DoesNotContain(h.Fga.Received, c => c.Relation == "delegator");
    }

    [Fact]
    public async Task Delegated_agent_must_act_for_a_user()
    {
        var r = await new TestHarness().Engine.DecideAsync(Call("kb.search", new { query = "vpn" }),
            Autonomous("support-copilot", "kb.search"), Ct);
        Assert.Equal("PRINCIPAL.DELEGATION_REQUIRED", r.Reasons[0].Code);
    }

    [Fact]
    public async Task Unknown_agent_and_unknown_tool_are_denied()
    {
        var h = new TestHarness();
        var unknownTool = await h.Engine.DecideAsync(Call("db.drop", new { }), Delegated("alice", "invoice-assistant"), Ct);
        Assert.Equal("REQUEST.UNKNOWN_TOOL", unknownTool.Reasons[0].Code);

        var unknownAgent = await h.Engine.DecideAsync(Call("kb.search", new { query = "x" }), Delegated("alice", "rogue-agent", "kb.search"), Ct);
        Assert.Equal("PRINCIPAL.UNKNOWN_AGENT", unknownAgent.Reasons[0].Code);
    }

    [Fact]
    public async Task Kill_switch_on_agent_denies_everything_it_does()
    {
        var h = new TestHarness();
        await h.KillSwitch.ActivateAsync(new KillSwitchEntry(KillSwitchScope.Agent, "support-copilot", "incident 42", "user:secops", DateTimeOffset.UtcNow), Ct);
        var r = await h.Engine.DecideAsync(Call("kb.search", new { query = "vpn" }), Delegated("bob", "support-copilot", "kb.search"), Ct);
        Assert.Equal("KILLSWITCH.AGENT", r.Reasons[0].Code);

        await h.KillSwitch.DeactivateAsync(KillSwitchScope.Agent, "support-copilot", Ct);
        r = await h.Engine.DecideAsync(Call("kb.search", new { query = "vpn" }), Delegated("bob", "support-copilot", "kb.search"), Ct);
        Assert.Equal(DecisionOutcome.Permit, r.Decision);
    }

    [Fact]
    public async Task External_email_requires_approval_internal_does_not()
    {
        var h = new TestHarness();
        var external = await h.Engine.DecideAsync(Call("email.send", new { to = "vendor@fabrikam.com", subject = "Remittance" }),
            Delegated("alice", "invoice-assistant", "email.send"), Ct);
        Assert.True(external.Decision == DecisionOutcome.RequireApproval, $"{external.Decision}: {string.Join(", ", external.Reasons.Select(x => $"{x.Code} {x.Message}"))}");

        var internalMail = await h.Engine.DecideAsync(Call("email.send", new { to = "ap@contoso.com", subject = "Remittance" }),
            Delegated("alice", "invoice-assistant", "email.send"), Ct);
        Assert.Equal(DecisionOutcome.PermitWithObligations, internalMail.Decision);
    }

    [Fact]
    public async Task Ticket_queue_must_be_allowed_value()
    {
        var r = await new TestHarness().Engine.DecideAsync(Call("tickets.create", new { queue = "hr", title = "Laptop" }),
            Delegated("bob", "support-copilot", "tickets.write"), Ct);
        Assert.Equal("ARGUMENT.RULE_VIOLATION", r.Reasons[0].Code);
    }

    [Fact]
    public async Task An_agent_of_another_tenant_is_unknown_even_with_the_same_name()
    {
        // P3.9: the registry is looked up in the token's tenant. contoso's invoice-assistant is not fabrikam's.
        var fabrikam = Delegated("alice", "invoice-assistant", "invoices.read") with { TenantId = "fabrikam" };
        var r = await new TestHarness().Engine.DecideAsync(Call("invoices.get", new { invoiceId = "INV-42" }), fabrikam, Ct);
        Assert.Equal(DecisionOutcome.Deny, r.Decision);
        Assert.Equal("REQUEST.UNKNOWN_TOOL", r.Reasons[0].Code);   // fabrikam has no invoices.get either
    }

    [Fact]
    public async Task Every_agent_in_an_a2a_chain_needs_the_tool_grant()
    {
        var h = new TestHarness();
        var chain = new GatewayPrincipal("user:alice", ["agent:invoice-assistant", "agent:support-copilot"], "contoso", new HashSet<string> { "invoices.read" },
            DpopThumbprint: TestKey);
        h.Fga.Deny.Add("agent:support-copilot allowed_agent tool:invoices.get");
        var r = await h.Engine.DecideAsync(Call("invoices.get", new { invoiceId = "INV-42" }), chain, Ct);
        Assert.Equal(DecisionOutcome.Deny, r.Decision);
        Assert.Contains("support-copilot", r.Reasons[0].Message);
    }

    [Fact]
    public async Task Resource_ids_cannot_smuggle_fga_syntax()
    {
        var r = await new TestHarness().Engine.DecideAsync(Call("invoices.get", new { invoiceId = "INV-42#viewer" }),
            Delegated("alice", "invoice-assistant", "invoices.read"), Ct);
        Assert.Equal("REQUEST.INVALID_RESOURCE_ID", r.Reasons[0].Code);
    }

    [Fact]
    public async Task Every_decision_is_audited_in_a_verifiable_chain()
    {
        var audit = new InMemoryAuditSink();
        var h = new TestHarness { Audit = audit };
        var first = await h.Engine.DecideAsync(Call("kb.search", new { query = "a" }), Delegated("alice", "support-copilot", "kb.search"), Ct);
        await h.Engine.DecideAsync(Call("db.drop", new { }), Delegated("alice", "support-copilot"), Ct);
        await h.Engine.DecideAsync(Call("invoices.get", new { invoiceId = "INV-1" }), Autonomous("report-bot", "invoices.read"), Ct);

        var verification = await audit.VerifyAsync(Ct);
        Assert.True(verification.Valid);
        Assert.Equal(3, verification.RecordsChecked);

        var stored = await audit.GetAsync(first.DecisionId, Ct);
        Assert.NotNull(stored);
        Assert.Equal("user:alice", stored.Subject);
        Assert.StartsWith("sha256:", stored.ArgumentsHash);
    }

    [Fact]
    public void Tampering_breaks_the_chain()
    {
        var a = AuditHasher.Seal(Record("d1", DecisionOutcome.Deny), 1, AuditHasher.Genesis);
        var b = AuditHasher.Seal(Record("d2", DecisionOutcome.Deny), 2, a.Hash);
        Assert.True(AuditHasher.Verify([a, b]).Valid);

        var tampered = b with { Decision = DecisionOutcome.Permit };
        var result = AuditHasher.Verify([a, tampered]);
        Assert.False(result.Valid);
        Assert.Equal(2, result.FirstBrokenSequence);
    }

    [Fact]
    public async Task No_audit_no_permit_for_risky_tools_but_low_risk_reads_continue()
    {
        var h = new TestHarness { Audit = new FailingAudit() };
        var pay = await h.Engine.DecideAsync(Call("payments.pay", new { invoiceId = "INV-42", amount = 10, currency = "USD" }),
            Delegated("alice", "invoice-assistant", PayScopes), Ct);
        Assert.Equal("AUDIT.UNAVAILABLE", pay.Reasons[0].Code);
        Assert.Equal((DecisionEngine.AuditStage, "error"), (pay.Stages[^1].Stage, pay.Stages[^1].Result));

        var read = await h.Engine.DecideAsync(Call("kb.search", new { query = "x" }), Delegated("alice", "support-copilot", "kb.search"), Ct);
        Assert.Equal(DecisionOutcome.Permit, read.Decision);
    }

    [Fact]
    public async Task Shadow_tool_lets_the_call_through_and_records_what_enforcement_would_do()
    {
        var audit = new InMemoryAuditSink();
        var h = new TestHarness { Audit = audit };
        h.Fga.Deny.Add("agent:support-copilot allowed_agent tool:analytics.query");

        var r = await h.Engine.DecideAsync(Call("analytics.query", new { query = "select 1" }),
            Delegated("bob", "support-copilot", "kb.search"), "pep:gateway-proxy", Ct);

        Assert.Equal(DecisionOutcome.Permit, r.Decision);
        Assert.Equal(DecisionOutcome.Deny, r.ShadowDecision);
        Assert.Equal("SHADOW.NOT_ENFORCED", r.Reasons[0].Code);
        Assert.Equal("FGA.RELATIONSHIP_MISSING", r.Reasons[1].Code);

        var stored = (await audit.GetAsync(r.DecisionId, Ct))!;
        Assert.Equal(DecisionOutcome.Deny, stored.ShadowDecision);
        Assert.Equal("pep:gateway-proxy", stored.EnforcementPoint);
        Assert.True((await audit.VerifyAsync(Ct)).Valid);
    }

    [Fact]
    public async Task Shadow_mode_never_overrides_the_kill_switch_or_an_unknown_agent()
    {
        var h = new TestHarness();
        var unknown = await h.Engine.DecideAsync(Call("analytics.query", new { query = "x" }), Delegated("bob", "rogue-agent", "kb.search"), Ct);
        Assert.Equal(DecisionOutcome.Deny, unknown.Decision);
        Assert.Null(unknown.ShadowDecision);

        await h.KillSwitch.ActivateAsync(new KillSwitchEntry(KillSwitchScope.Tool, "analytics.query", "incident", "user:secops", DateTimeOffset.UtcNow), Ct);
        var killed = await h.Engine.DecideAsync(Call("analytics.query", new { query = "x" }), Delegated("bob", "support-copilot", "kb.search"), Ct);
        Assert.Equal(DecisionOutcome.Deny, killed.Decision);
        Assert.Null(killed.ShadowDecision);
    }

    [Fact]
    public async Task Shadow_mode_never_overrides_the_registry_lifecycle()
    {
        // A tool whose switch to Shadow is still pending review is denied, not shadowed.
        var pending = new TestHarness { Registry = TestHarness.LoadRegistry(tool: t => t.Id == "analytics.query" ? t with { Status = LifecycleStatus.PendingReview } : t) };
        var r = await pending.Engine.DecideAsync(Call("analytics.query", new { query = "x" }), Delegated("bob", "support-copilot", "kb.search"), Ct);
        Assert.Equal(DecisionOutcome.Deny, r.Decision);
        Assert.Null(r.ShadowDecision);
        Assert.Equal("REQUEST.TOOL_NOT_APPROVED", r.Reasons[0].Code);

        // A suspended agent calling a shadowed tool is denied too.
        var suspended = new TestHarness { Registry = TestHarness.LoadRegistry(agent: a => a.Id == "support-copilot" ? a with { Status = LifecycleStatus.Suspended } : a) };
        r = await suspended.Engine.DecideAsync(Call("analytics.query", new { query = "x" }), Delegated("bob", "support-copilot", "kb.search"), Ct);
        Assert.Equal(DecisionOutcome.Deny, r.Decision);
        Assert.Null(r.ShadowDecision);
        Assert.Equal("PRINCIPAL.AGENT_NOT_APPROVED", r.Reasons[0].Code);
    }

    [Fact]
    public void Records_written_before_phase_1_fields_still_verify()
    {
        // Phase 0 payloads had no shadowDecision/enforcementPoint; null fields must not change the hash.
        var sealedRecord = AuditHasher.Seal(Record("d1", DecisionOutcome.Deny), 1, AuditHasher.Genesis);
        var json = AuditHasher.Serialize(sealedRecord);
        Assert.DoesNotContain("shadowDecision", json);
        Assert.DoesNotContain("enforcementPoint", json);
        Assert.True(AuditHasher.Verify([AuditHasher.Deserialize(json)]).Valid);
    }

    private static AuditRecord Record(string id, DecisionOutcome outcome) => new()
    {
        DecisionId = id, Timestamp = DateTimeOffset.UnixEpoch, Tenant = "t", Subject = "user:a",
        Tool = "kb.search", ArgumentsHash = "sha256:x", Decision = outcome
    };
}
