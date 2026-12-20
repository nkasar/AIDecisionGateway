using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.Approvals.Api.Data;
using DecisionGateway.Approvals.Api.Domain;
using Microsoft.IdentityModel.JsonWebTokens;

namespace DecisionGateway.Approvals.Tests;

/// <summary>
/// Approvals of two tenants that share user, agent and tool names (P3.10, ADR 0014): neither sees, decides or spends
/// anything of the other's.
/// </summary>
[Trait("Category", "Integration")]
[Trait("Category", "Security")]
public sealed class ApprovalTenantTests(ApprovalsHost host)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly JsonSerializerOptions Json = ApprovalService.Json;
    private static int _amount = 700_000;

    /// <summary>The same call by the same names, in any tenant.</summary>
    private static ApprovalDraft Draft(int amount, string tenant, params string[] actors)
    {
        var args = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(JsonSerializer.Serialize(new { invoiceId = "INV-42", amount }))!;
        return new ApprovalDraft
        {
            DecisionId = Guid.NewGuid().ToString(), Tenant = tenant, Subject = "user:alice", Actors = actors.Length > 0 ? actors : ["agent:invoice-assistant"],
            Agent = "invoice-assistant", Tool = "payments.pay", RiskTier = 3, Arguments = args, ArgumentsHash = CanonicalJson.Hash(args),
            Reasons = [new Reason("ARGUMENT.APPROVAL_REQUIRED", "Payments over 1,000 need human approval.")], Policy = ApprovalPolicy.Default
        };
    }

    private async Task<(string Id, bool Existing)> OpenAsync(ApprovalDraft draft)
    {
        var resp = await host.Service().PostAsJsonAsync("/v1/approvals", draft, Json, Ct);
        resp.EnsureSuccessStatusCode();
        var body = await resp.Content.ReadFromJsonAsync<JsonElement>(Ct);
        return (body.GetProperty("id").GetString()!, body.GetProperty("existing").GetBoolean());
    }

    private Task<HttpResponseMessage> Requester(string id, string tenant) =>
        host.Service().GetAsync($"/v1/approvals/{id}/requester?tenant={tenant}&subject=user:alice&agent=invoice-assistant", Ct);

    [Fact]
    public async Task The_same_call_in_two_tenants_is_two_requests()
    {
        var amount = Interlocked.Increment(ref _amount);
        var contoso = await OpenAsync(Draft(amount, "contoso"));
        var fabrikam = await OpenAsync(Draft(amount, "fabrikam"));
        Assert.False(fabrikam.Existing);
        Assert.NotEqual(contoso.Id, fabrikam.Id);
        Assert.Equal((contoso.Id, true), await OpenAsync(Draft(amount, "contoso")));
    }

    [Fact]
    public async Task The_same_call_through_another_chain_is_another_request()
    {
        var amount = Interlocked.Increment(ref _amount);
        var direct = await OpenAsync(Draft(amount, "contoso"));
        var asked = await OpenAsync(Draft(amount, "contoso", "agent:invoice-assistant", "agent:support-copilot"));
        Assert.NotEqual(direct.Id, asked.Id);
        Assert.Equal((asked.Id, true), await OpenAsync(Draft(amount, "contoso", "agent:invoice-assistant", "agent:support-copilot")));

        var seen = await host.Approver("bob").GetFromJsonAsync<JsonElement>($"/v1/approvals/{asked.Id}", Ct);
        Assert.Contains("asked by support-copilot", seen.GetProperty("summary").GetString());
    }

    [Fact]
    public async Task An_approver_of_another_tenant_finds_and_decides_nothing()
    {
        var (id, _) = await OpenAsync(Draft(Interlocked.Increment(ref _amount), "contoso"));
        var mallory = host.ApproverOf("fabrikam", "mallory");

        Assert.DoesNotContain(id, await mallory.GetStringAsync("/v1/approvals", Ct));
        Assert.Equal(HttpStatusCode.NotFound, (await mallory.GetAsync($"/v1/approvals/{id}", Ct)).StatusCode);
        foreach (var action in new[] { "approve", "reject" })
            Assert.Equal(HttpStatusCode.NotFound, (await mallory.PostAsJsonAsync($"/v1/approvals/{id}:{action}", new { note = "x" }, Ct)).StatusCode);
        Assert.Equal("[]", await mallory.GetStringAsync($"/v1/events?approvalId={id}", Ct));

        // Their own tenant's approver, and the SIEM export, do.
        Assert.Contains(id, await host.Approver("bob").GetStringAsync("/v1/approvals", Ct));
        Assert.Contains("approval.requested", await host.Approver("bob").GetStringAsync($"/v1/events?approvalId={id}", Ct));
        Assert.Contains("approval.requested", await host.Service("approvals.read").GetStringAsync($"/v1/events?approvalId={id}", Ct));
        Assert.Equal(HttpStatusCode.OK, (await host.Approver("bob").PostAsJsonAsync($"/v1/approvals/{id}:approve", new { note = "ok" }, Ct)).StatusCode);
    }

    [Fact]
    public async Task A_grant_names_its_tenant_and_is_handed_to_no_other()
    {
        var (id, _) = await OpenAsync(Draft(Interlocked.Increment(ref _amount), "fabrikam"));
        Assert.Equal(HttpStatusCode.OK, (await host.ApproverOf("fabrikam", "frank").PostAsJsonAsync($"/v1/approvals/{id}:approve", new { note = "ok" }, Ct)).StatusCode);

        Assert.Equal(HttpStatusCode.NotFound, (await Requester(id, "contoso")).StatusCode);
        var view = await (await Requester(id, "fabrikam")).Content.ReadFromJsonAsync<ApprovalStatusView>(Json, Ct);
        Assert.Equal("fabrikam", new JsonWebToken(view!.Grant).GetPayloadValue<string>("tid"));
    }

    [Fact]
    public void Notices_go_to_the_requests_own_tenant()
    {
        var o = new NotificationOptions
        {
            Recipients =
            [
                new RecipientList { Approver = "role:gateway.approver", Emails = ["bob@contoso.test"] },
                new RecipientList { Tenant = "fabrikam", Approver = "role:gateway.approver", Emails = ["fiona@fabrikam.test"] }
            ]
        };
        ApprovalNotice Notice(string tenant) => new("apr_1", tenant, "pays", "payments.pay", "user:alice", "invoice-assistant", 3,
            ["role:gateway.approver"], DateTimeOffset.UtcNow, []);
        Assert.Equal(["bob@contoso.test"], EmailNotifier.RecipientsOf(o, Notice("contoso")));
        Assert.Equal(["fiona@fabrikam.test"], EmailNotifier.RecipientsOf(o, Notice("fabrikam")));
        Assert.Empty(EmailNotifier.RecipientsOf(o, Notice("woodgrove")));
    }
}
