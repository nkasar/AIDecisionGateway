using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.Approvals.Api.Domain;
using DecisionGateway.Approvals.Client;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Approvals.Tests;

[Trait("Category", "Integration")]
public sealed class ApprovalApiTests(ApprovalsHost host)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly JsonSerializerOptions Json = ApprovalService.Json;
    private static int _amount = 2000;

    /// <summary>A payment on INV-42 that alice's invoice-assistant was told needs approval; each call gets its own amount.</summary>
    private static ApprovalDraft Draft(double? amount = null, string subject = "user:alice", ApprovalPolicy? policy = null)
    {
        var args = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(
            JsonSerializer.Serialize(new { invoiceId = "INV-42", amount = amount ?? Interlocked.Increment(ref _amount), currency = "USD" }))!;
        return new ApprovalDraft
        {
            DecisionId = Guid.NewGuid().ToString(), Tenant = "contoso", Subject = subject, Actors = ["agent:invoice-assistant"],
            Agent = "invoice-assistant", AgentOwner = "group:finance-engineering", Tool = "payments.pay", RiskTier = 3,
            Arguments = args, ArgumentsHash = CanonicalJson.Hash(args), Resource = "invoice:INV-42",
            Reasons = [new Reason("ARGUMENT.APPROVAL_REQUIRED", "Payments over 1,000 need human approval.")],
            Policy = policy ?? ApprovalPolicy.Default
        };
    }

    private async Task<string> OpenAsync(ApprovalDraft draft, HttpClient? service = null)
    {
        var resp = await (service ?? host.Service()).PostAsJsonAsync("/v1/approvals", draft, Json, Ct);
        Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
        return (await resp.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("id").GetString()!;
    }

    private async Task<JsonElement> Problem(HttpResponseMessage resp, HttpStatusCode status)
    {
        Assert.Equal(status, resp.StatusCode);
        return await resp.Content.ReadFromJsonAsync<JsonElement>(Ct);
    }

    private Task<HttpResponseMessage> Decide(HttpClient who, string id, string action, string? note = null) =>
        who.PostAsJsonAsync($"/v1/approvals/{id}:{action}", new { note }, Ct);

    private async Task<ApprovalStatusView> Status(string id, string subject = "user:alice", string agent = "invoice-assistant")
    {
        var resp = await host.Service().GetAsync($"/v1/approvals/{id}/requester?tenant=contoso&subject={subject}&agent={agent}", Ct);
        resp.EnsureSuccessStatusCode();
        return (await resp.Content.ReadFromJsonAsync<ApprovalStatusView>(Json, Ct))!;
    }

    [Fact]
    public async Task A_retried_call_finds_the_request_it_already_opened()
    {
        var draft = Draft();
        var id = await OpenAsync(draft);
        var again = await host.Service().PostAsJsonAsync("/v1/approvals", draft with { DecisionId = "retry" }, Json, Ct);
        Assert.Equal(HttpStatusCode.OK, again.StatusCode);
        var body = await again.Content.ReadFromJsonAsync<JsonElement>(Ct);
        Assert.Equal(id, body.GetProperty("id").GetString());
        Assert.True(body.GetProperty("existing").GetBoolean());
    }

    [Fact]
    public async Task Approvers_are_notified_once_per_new_request()
    {
        var draft = Draft();
        var id = await OpenAsync(draft);
        await host.Service().PostAsJsonAsync("/v1/approvals", draft with { DecisionId = "retry" }, Json, Ct); // same call again

        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (!host.Notices.Sent.Any(n => n.ApprovalId == id) && DateTime.UtcNow < deadline) await Task.Delay(50, Ct);
        await Task.Delay(200, Ct);
        var notice = Assert.Single(host.Notices.Sent, n => n.ApprovalId == id);
        Assert.Equal(("payments.pay", "user:alice", "invoice-assistant"), (notice.Tool, notice.Subject, notice.Agent));
        Assert.Equal(["role:gateway.approver"], notice.Approvers);
        Assert.Contains("wants to run payments.pay", notice.Summary);
    }

    [Fact]
    public async Task A_request_whose_hash_does_not_match_its_arguments_is_refused()
    {
        var resp = await host.Service().PostAsJsonAsync("/v1/approvals", Draft() with { ArgumentsHash = "sha256:00" }, Json, Ct);
        Assert.Equal("HASH_MISMATCH", (await Problem(resp, HttpStatusCode.BadRequest)).GetProperty("code").GetString());
    }

    [Fact]
    public async Task Only_the_decision_service_opens_requests_and_only_approvers_see_the_inbox()
    {
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.Anonymous().PostAsJsonAsync("/v1/approvals", Draft(), Json, Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.Service("registry.read").PostAsJsonAsync("/v1/approvals", Draft(), Json, Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.Approver("bob").PostAsJsonAsync("/v1/approvals", Draft(), Json, Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.User("carol", ["registry.viewer"]).GetAsync("/v1/approvals", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await host.Approver("bob").GetAsync("/v1/approvals?status=Pending", Ct)).StatusCode);
    }

    [Fact]
    public async Task The_user_the_call_acts_for_cannot_approve_it()
    {
        var id = await OpenAsync(Draft());
        var alice = host.Approver("alice", "finance");

        var view = await alice.GetFromJsonAsync<JsonElement>($"/v1/approvals/{id}", Ct);
        Assert.False(view.GetProperty("canDecide").GetBoolean());
        var resp = await Decide(alice, id, "approve");
        Assert.Equal("SEPARATION_OF_DUTIES", (await Problem(resp, HttpStatusCode.Forbidden)).GetProperty("code").GetString());
        Assert.Equal(ApprovalStatus.Pending, (await Status(id)).Status);
    }

    [Fact]
    public async Task Owners_of_the_agent_cannot_approve_its_calls()
    {
        var id = await OpenAsync(Draft());
        var resp = await Decide(host.Approver("dave", "finance-engineering"), id, "approve");
        Assert.Equal("SEPARATION_OF_DUTIES", (await Problem(resp, HttpStatusCode.Forbidden)).GetProperty("code").GetString());
    }

    [Fact]
    public async Task Only_the_tools_approvers_decide()
    {
        var id = await OpenAsync(Draft(policy: new ApprovalPolicy { Approvers = ["group:treasury"] }));
        var resp = await Decide(host.Approver("bob", "support"), id, "approve");
        Assert.Equal("NOT_AN_APPROVER", (await Problem(resp, HttpStatusCode.Forbidden)).GetProperty("code").GetString());
        Assert.Equal(HttpStatusCode.OK, (await Decide(host.User("erin", ["gateway.approver"], ["treasury"]), id, "approve")).StatusCode);
    }

    [Fact]
    public async Task Approving_a_tier_3_call_needs_a_recent_mfa_sign_in_and_rejecting_does_not()
    {
        var id = await OpenAsync(Draft());
        var passwordOnly = host.User("bob", ["gateway.approver"], ["support"], mfa: false);

        var view = await passwordOnly.GetFromJsonAsync<JsonElement>($"/v1/approvals/{id}", Ct);
        Assert.True(view.GetProperty("canDecide").GetBoolean());
        Assert.True(view.GetProperty("stepUpToApprove").GetBoolean());

        var refused = await Decide(passwordOnly, id, "approve");
        var problem = await Problem(refused, HttpStatusCode.Unauthorized);
        Assert.Equal(("insufficient_user_authentication", "mfa", 600),
            (problem.GetProperty("code").GetString(), problem.GetProperty("acr_values").GetString(), problem.GetProperty("max_age").GetInt32()));
        Assert.Contains("acr_values=\"mfa\"", refused.Headers.WwwAuthenticate.ToString());

        var stale = host.User("bob", ["gateway.approver"], ["support"], signedInAt: DateTimeOffset.UtcNow.AddMinutes(-11));
        await Problem(await Decide(stale, id, "approve"), HttpStatusCode.Unauthorized);

        var fresh = host.User("bob", ["gateway.approver"], ["support"]);
        Assert.False((await fresh.GetFromJsonAsync<JsonElement>($"/v1/approvals/{id}", Ct)).GetProperty("stepUpToApprove").GetBoolean());
        Assert.Equal(HttpStatusCode.OK, (await Decide(fresh, id, "approve")).StatusCode);

        // Saying no is always safe: a password sign-in may reject.
        var other = await OpenAsync(Draft());
        Assert.Equal(HttpStatusCode.OK, (await Decide(passwordOnly, other, "reject")).StatusCode);
    }

    [Fact]
    public async Task Lower_tier_calls_can_be_approved_with_a_password_sign_in()
    {
        var id = await OpenAsync(Draft() with { Tool = "tickets.create", RiskTier = 2 });
        Assert.Equal(HttpStatusCode.OK, (await Decide(host.User("bob", ["gateway.approver"], ["support"], mfa: false), id, "approve")).StatusCode);
    }

    [Fact]
    public async Task An_approved_request_hands_its_grant_only_to_the_same_user_and_agent()
    {
        var id = await OpenAsync(Draft());
        Assert.Null((await Status(id)).Grant);
        var approved = await (await Decide(host.Approver("bob", "support"), id, "approve", "checked with treasury")).Content.ReadFromJsonAsync<JsonElement>(Ct);
        Assert.Equal("Approved", approved.GetProperty("status").GetString());
        Assert.Equal("user:bob", approved.GetProperty("decidedBy").GetString());

        var status = await Status(id);
        Assert.Equal(ApprovalStatus.Approved, status.Status);
        Assert.NotNull(status.Grant);
        Assert.Equal(HttpStatusCode.NotFound, (await host.Service().GetAsync($"/v1/approvals/{id}/requester?tenant=contoso&subject=user:alice&agent=report-bot", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await host.Service().GetAsync($"/v1/approvals/{id}/requester?tenant=contoso&subject=user:bob&agent=invoice-assistant", Ct)).StatusCode);

        var twice = await Decide(host.Approver("frank"), id, "reject");
        Assert.Equal("NOT_PENDING", (await Problem(twice, HttpStatusCode.Conflict)).GetProperty("code").GetString());
    }

    [Fact]
    public async Task A_rejected_request_yields_no_grant()
    {
        var id = await OpenAsync(Draft());
        Assert.Equal(HttpStatusCode.OK, (await Decide(host.Approver("bob"), id, "reject", "not this month")).StatusCode);
        var status = await Status(id);
        Assert.Equal((ApprovalStatus.Rejected, null, "not this month"), (status.Status, status.Grant, status.Note));
    }

    /// <summary>The decision service's real client: verifies the grant against the published keys, then spends it once.</summary>
    [Fact]
    public async Task The_decision_service_verifies_a_real_grant_and_spends_it_once()
    {
        var draft = Draft();
        var id = await OpenAsync(draft);
        await Decide(host.Approver("bob"), id, "approve");
        var grant = (await Status(id)).Grant!;

        var gateway = Gateway(host.App);
        var (verified, error) = await gateway.VerifyAsync(grant, Ct);
        Assert.Null(error);
        Assert.Equal((id, "payments.pay", draft.ArgumentsHash, "user:alice"), (verified!.ApprovalId, verified.Tool, verified.ArgumentsHash, verified.Subject));
        Assert.Equal(["agent:invoice-assistant"], verified.Actors);

        Assert.True(await gateway.RedeemAsync(verified, "dec-1", Ct));
        Assert.False(await gateway.RedeemAsync(verified, "dec-2", Ct));
        Assert.Equal(ApprovalStatus.Used, (await Status(id)).Status);

        var tampered = grant[..^4] + (grant[^4] == 'A' ? "B" : "A") + grant[^3..];
        Assert.NotNull((await gateway.VerifyAsync(tampered, Ct)).Error);
        Assert.Equal("not a JWT", (await gateway.VerifyAsync("nonsense", Ct)).Error);
    }

    [Fact]
    public async Task A_spent_grant_goes_back_only_for_the_decision_that_spent_it_and_is_then_good_for_one_use()
    {
        var id = await OpenAsync(Draft());
        await Decide(host.Approver("bob"), id, "approve");
        var gateway = Gateway(host.App);
        var (grant, _) = await gateway.VerifyAsync((await Status(id)).Grant!, Ct);

        Assert.False(await gateway.ReleaseAsync(grant!, "dec-1", Ct));                                  // not spent yet
        Assert.True(await gateway.RedeemAsync(grant!, "dec-1", Ct));
        Assert.True(await gateway.RedeemAsync(grant!, "dec-1", Ct));                                    // the same decision: its answer got lost
        Assert.False(await gateway.RedeemAsync(grant!, "dec-2", Ct));
        Assert.False(await gateway.ReleaseAsync(grant!, "dec-2", Ct));                                  // someone else's
        Assert.False(await gateway.ReleaseAsync(grant! with { Jti = "grt_other" }, "dec-1", Ct));
        Assert.Equal(ApprovalStatus.Used, (await Status(id)).Status);

        Assert.True(await gateway.ReleaseAsync(grant!, "dec-1", Ct));
        Assert.False(await gateway.ReleaseAsync(grant!, "dec-1", Ct));
        Assert.Equal(ApprovalStatus.Approved, (await Status(id)).Status);
        Assert.True(await gateway.RedeemAsync(grant!, "dec-2", Ct));
        Assert.False(await gateway.RedeemAsync(grant!, "dec-3", Ct));
        Assert.False(await gateway.ReleaseAsync(grant!, "dec-1", Ct));                                  // a late one doesn't undo dec-2

        var bob = host.Approver("bob");
        var log = await bob.GetFromJsonAsync<JsonElement[]>($"/v1/events?approvalId={id}&order=asc", Ct);
        Assert.Equal(["grant.used", "grant.refused", "grant.released", "grant.used", "grant.refused"],
            log!.Select(e => e.GetProperty("action").GetString()!).Where(a => a.StartsWith("grant.", StringComparison.Ordinal)));
        Assert.True((await bob.GetFromJsonAsync<JsonElement>("/v1/events:verify", Ct)).GetProperty("valid").GetBoolean());

        // People can't release: only the decision service.
        Assert.False((await bob.PostAsJsonAsync($"/v1/approvals/{id}:release", new { jti = grant!.Jti, decisionId = "dec-2" }, Ct)).IsSuccessStatusCode);
    }

    [Fact]
    public async Task The_decision_service_client_opens_requests_and_reads_status()
    {
        var gateway = Gateway(host.App);
        var draft = Draft();
        var id = await gateway.RequestAsync(draft, Ct);
        Assert.Equal(id, await gateway.RequestAsync(draft, Ct));
        Assert.Equal(ApprovalStatus.Pending, (await gateway.GetForRequesterAsync(id, "contoso", "user:alice", "invoice-assistant", Ct))!.Status);
        Assert.Null(await gateway.GetForRequesterAsync(id, "contoso", "user:mallory", "invoice-assistant", Ct));
    }

    [Fact]
    public async Task Requests_and_grants_expire_and_the_log_stays_intact()
    {
        var clock = new ManualClock();
        await using var app = host.CreateApp("approvaldb_expiry", clock);
        var service = host.Service(app: app);
        var id = await OpenAsync(Draft(policy: new ApprovalPolicy { ExpiresAfterMinutes = 30 }), service);
        var approvedId = await OpenAsync(Draft(), service);
        Assert.Equal(HttpStatusCode.OK, (await Decide(host.User("bob", ["gateway.approver"], app: app), approvedId, "approve")).StatusCode);

        clock.Now += TimeSpan.FromMinutes(31); // request past 30 minutes; grant past its 15
        using (var scope = app.Services.CreateScope())
            Assert.Equal(2, await scope.ServiceProvider.GetRequiredService<ApprovalService>().ExpireAsync(Ct));

        var late = await Decide(host.User("bob", ["gateway.approver"], app: app), id, "approve");
        Assert.Equal("NOT_PENDING", (await Problem(late, HttpStatusCode.Conflict)).GetProperty("code").GetString());
        var gateway = Gateway(app, clock);
        var redeem = await service.PostAsJsonAsync($"/v1/approvals/{approvedId}:redeem", new { jti = "whatever", decisionId = "d" }, Ct);
        Assert.Equal(HttpStatusCode.Conflict, redeem.StatusCode);

        var chain = await host.User("bob", ["gateway.approver"], app: app).GetFromJsonAsync<JsonElement>("/v1/events:verify", Ct);
        Assert.True(chain.GetProperty("valid").GetBoolean());
        Assert.True(chain.GetProperty("events").GetInt64() >= 5);
    }

    [Fact]
    public async Task The_siem_export_reads_the_log_oldest_first_and_can_do_nothing_else()
    {
        await using var app = host.CreateApp("approvaldb_siem");
        var service = host.Service(app: app);
        await OpenAsync(Draft(), service);
        await OpenAsync(Draft(amount: 200), service);

        var siem = host.Service("approvals.read", app);
        var all = await siem.GetFromJsonAsync<JsonElement[]>("/v1/events?order=asc", Ct);
        var revisions = all!.Select(e => e.GetProperty("revision").GetInt64()).ToList();
        Assert.True(revisions.Count >= 2);
        Assert.Equal(revisions.Order(), revisions);
        var rest = await siem.GetFromJsonAsync<JsonElement[]>($"/v1/events?order=asc&after={revisions[0]}", Ct);
        Assert.Equal(revisions.Skip(1), rest!.Select(e => e.GetProperty("revision").GetInt64()));

        // approvals.read opens nothing and sees no inbox.
        Assert.Equal(HttpStatusCode.Forbidden, (await siem.PostAsJsonAsync("/v1/approvals", Draft(), Json, Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await siem.GetAsync("/v1/approvals", Ct)).StatusCode); // the inbox takes people only
    }

    private HttpApprovalGateway Gateway(WebApplicationFactory<Program> app, TimeProvider? clock = null) => new(
        new AppClients(app), new FixedToken(host.ServiceToken()),
        Options.Create(new ApprovalsOptions { Url = "http://localhost" }), clock ?? TimeProvider.System);

    private sealed class AppClients(WebApplicationFactory<Program> app) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => app.CreateClient();
    }

    private sealed class FixedToken(string token) : IApprovalTokenSource
    {
        public Task<string> GetTokenAsync(CancellationToken ct) => Task.FromResult(token);
        public void Invalidate() { }
    }
}
