using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.Approvals.Api.Domain;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;

namespace DecisionGateway.Approvals.Tests;

/// <summary>Confirmations on the user's device (CIBA, P2.3): step-up for a user who isn't at the screen.</summary>
[Trait("Category", "Integration")]
public sealed class ConfirmationTests(ApprovalsHost host)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly JsonSerializerOptions Json = ApprovalService.Json;
    private static int _amount = 400;

    private static ApprovalDraft Confirmation(string subject = "user:alice")
    {
        var args = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(
            JsonSerializer.Serialize(new { invoiceId = "INV-42", amount = Interlocked.Increment(ref _amount), currency = "USD" }))!;
        return new ApprovalDraft
        {
            DecisionId = Guid.NewGuid().ToString(), Tenant = "contoso", Subject = subject, Actors = ["agent:invoice-assistant"],
            Agent = "invoice-assistant", AgentOwner = "group:finance-engineering", Tool = "payments.pay", RiskTier = 3,
            Arguments = args, ArgumentsHash = CanonicalJson.Hash(args), Resource = "invoice:INV-42",
            Reasons = [new Reason("STEPUP.REQUIRED", "payments.pay needs a mfa sign-in within 10 minutes.")],
            Policy = new ApprovalPolicy { Approvers = [subject] }, Kind = ApprovalKind.Confirmation
        };
    }

    private async Task<(string Id, string AuthReqId, string Binding)> SendAsync(ApprovalDraft d)
    {
        var resp = await host.Service().PostAsJsonAsync("/v1/approvals", d, Json, Ct);
        Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
        var id = (await resp.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("id").GetString()!;
        var sent = host.Ciba.Sent.Last();
        return (id, sent.AuthReqId, sent.BindingMessage);
    }

    private async Task PollAsync()
    {
        using var scope = host.App.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<ApprovalService>().PollConfirmationsAsync(Ct);
    }

    private async Task<ApprovalStatusView> StatusAsync(string id)
    {
        var resp = await host.Service().GetAsync($"/v1/approvals/{id}/requester?tenant=contoso&subject=user:alice&agent=invoice-assistant", Ct);
        resp.EnsureSuccessStatusCode();
        return (await resp.Content.ReadFromJsonAsync<ApprovalStatusView>(Json, Ct))!;
    }

    /// <summary>P3.10: the same names in another tenant are another user's call, with a confirmation of its own.</summary>
    [Fact]
    public async Task The_same_call_in_another_tenant_is_confirmed_separately()
    {
        var d = Confirmation();
        Assert.NotEqual((await SendAsync(d)).Id, (await SendAsync(d with { Tenant = "fabrikam" })).Id);
    }

    [Fact]
    public async Task A_confirmation_goes_to_the_users_device_once_and_not_to_approvers()
    {
        var d = Confirmation();
        var (id, _, binding) = await SendAsync(d);
        Assert.Equal("alice", host.Ciba.Sent.Last().User);
        Assert.Matches(@"^payments\.pay-[0-9A-F]{4}$", binding);

        var again = await host.Service().PostAsJsonAsync("/v1/approvals", d with { DecisionId = "retry" }, Json, Ct);
        Assert.Equal(HttpStatusCode.OK, again.StatusCode); // the retried call finds it; nothing new is sent
        Assert.Equal(id, (await again.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("id").GetString());
        Assert.Single(host.Ciba.Sent, s => s.BindingMessage == binding);

        var inbox = await host.Approver("bob").GetFromJsonAsync<JsonElement>("/v1/approvals?status=Pending", Ct);
        Assert.DoesNotContain(inbox.EnumerateArray(), a => a.GetProperty("id").GetString() == id);
        var decide = await host.Approver("bob").PostAsJsonAsync($"/v1/approvals/{id}:approve", new { note = "ok" }, Ct);
        Assert.Equal(HttpStatusCode.Conflict, decide.StatusCode);
        Assert.Equal("USER_CONFIRMS", (await decide.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("title").GetString());
        await Task.Delay(100, Ct); // the notifier runs in the background
        Assert.DoesNotContain(host.Notices.Sent, n => n.ApprovalId == id); // nobody is emailed
    }

    [Fact]
    public async Task Confirmed_on_the_device_by_the_user_it_becomes_a_confirmation_grant_for_that_call()
    {
        var (id, req, _) = await SendAsync(Confirmation());
        await PollAsync();
        Assert.Equal(ApprovalStatus.Pending, (await StatusAsync(id)).Status);

        host.Ciba.Answers[req] = new CibaPoll(CibaState.Confirmed, "alice");
        await PollAsync();
        var s = await StatusAsync(id);
        Assert.Equal((ApprovalStatus.Approved, "user:alice"), (s.Status, s.DecidedBy));
        var grant = new JsonWebToken(s.Grant!);
        Assert.Equal("confirmation", grant.GetPayloadValue<string>("kind"));
        Assert.Equal("payments.pay", grant.GetPayloadValue<string>("tool"));
    }

    [Theory]
    [InlineData(CibaState.Denied, null, ApprovalStatus.Rejected)]
    [InlineData(CibaState.Confirmed, "bob", ApprovalStatus.Rejected)]   // someone else answered: never counts
    [InlineData(CibaState.Expired, null, ApprovalStatus.Expired)]
    public async Task Declined_answered_by_someone_else_or_timed_out_it_gives_no_grant(CibaState state, string? user, ApprovalStatus expected)
    {
        var (id, req, _) = await SendAsync(Confirmation());
        host.Ciba.Answers[req] = new CibaPoll(state, user);
        await PollAsync();
        var s = await StatusAsync(id);
        Assert.Equal(expected, s.Status);
        Assert.Null(s.Grant);
    }

    [Fact]
    public async Task Only_a_call_made_for_a_user_known_to_the_identity_provider_can_be_confirmed()
    {
        var autonomous = await host.Service().PostAsJsonAsync("/v1/approvals", Confirmation("agent:report-bot"), Json, Ct);
        Assert.Equal(HttpStatusCode.BadRequest, autonomous.StatusCode);
        var unknown = await host.Service().PostAsJsonAsync("/v1/approvals", Confirmation("user:nobody"), Json, Ct);
        Assert.Equal(HttpStatusCode.BadGateway, unknown.StatusCode);
    }

    [Fact]
    public async Task An_approval_opened_after_step_up_says_so_in_its_grant()
    {
        var d = Confirmation() with { Kind = ApprovalKind.Approval, StepUpMet = true, Policy = ApprovalPolicy.Default };
        var resp = await host.Service().PostAsJsonAsync("/v1/approvals", d, Json, Ct);
        var id = (await resp.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("id").GetString()!;
        (await host.Approver("bob").PostAsJsonAsync($"/v1/approvals/{id}:approve", new { note = "ok" }, Ct)).EnsureSuccessStatusCode();
        var grant = new JsonWebToken((await StatusAsync(id)).Grant!);
        Assert.True(grant.GetPayloadValue<bool>("step_up"));
        Assert.False(grant.TryGetPayloadValue<string>("kind", out _));
    }
}
