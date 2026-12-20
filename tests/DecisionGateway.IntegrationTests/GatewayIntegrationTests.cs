using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.Decision.Fga;
using Microsoft.Extensions.DependencyInjection;
using OpenFga.Sdk.Client;
using OpenFga.Sdk.Client.Model;

namespace DecisionGateway.IntegrationTests;

/// <summary>Keycloak -> STS -> PDP -> OpenFGA with real containers, no fakes in the decision path.</summary>
[Trait("Category", "Integration")]
public sealed class GatewayIntegrationTests(GatewayStack stack)
{
    private static JsonElement Payload(string jwt)
    {
        var part = jwt.Split('.')[1].Replace('-', '+').Replace('_', '/');
        part = part.PadRight(part.Length + (4 - part.Length % 4) % 4, '=');
        return JsonDocument.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(part))).RootElement.Clone();
    }

    [Fact]
    public async Task Keycloak_user_token_becomes_a_delegated_gateway_token_with_groups()
    {
        var user = await stack.UserTokenAsync("alice");
        Assert.Equal(stack.RealmUrl, Payload(user).GetProperty("iss").GetString());

        var gateway = Payload(await stack.ExchangeAsync(user, "invoice-assistant"));

        Assert.Equal("user:alice", gateway.GetProperty("sub").GetString());
        Assert.Equal("agent:invoice-assistant", gateway.GetProperty("act").GetProperty("sub").GetString());
        Assert.Contains("finance", gateway.GetProperty("groups").EnumerateArray().Select(g => g.GetString()));
    }

    [Fact]
    public async Task Sts_refuses_a_user_token_that_keycloak_did_not_sign()
    {
        var user = await stack.UserTokenAsync("alice");
        var parts = user.Split('.');
        var forged = $"{parts[0]}.{parts[1]}.{parts[2][..^4]}AAAA";
        await Assert.ThrowsAsync<HttpRequestException>(() => stack.ExchangeAsync(forged, "invoice-assistant"));
    }

    [Fact]
    public async Task Payment_decisions_use_group_membership_from_the_token()
    {
        // tuples.json has no user->group tuples: alice's finance membership reaches OpenFGA only as a
        // contextual tuple from her Keycloak token, and it is what lets her pay.
        var alice = await stack.DelegatedTokenAsync("alice", "invoice-assistant", mfa: true);
        var bob = await stack.DelegatedTokenAsync("bob", "invoice-assistant", mfa: true);

        // Small amounts: the stack is shared, and alice's payments on one invoice add up (P3.10).
        Assert.Equal(DecisionOutcome.PermitWithObligations, (await stack.DecideAsync(alice, "payments.pay", new { invoiceId = "INV-42", amount = 50, currency = "USD" })).Decision);
        Assert.Equal(DecisionOutcome.RequireApproval, (await stack.DecideAsync(alice, "payments.pay", new { invoiceId = "INV-42", amount = 1200, currency = "USD" })).Decision);
        Assert.Equal(DecisionOutcome.Deny, (await stack.DecideAsync(alice, "payments.pay", new { invoiceId = "INV-42", amount = 6000, currency = "USD" })).Decision);
        var bobPays = await stack.DecideAsync(bob, "payments.pay", new { invoiceId = "INV-42", amount = 100, currency = "USD" });
        Assert.Equal(DecisionOutcome.Deny, bobPays.Decision);
    }

    [Fact]
    public async Task Payments_need_an_mfa_sign_in_and_keycloak_password_sign_ins_are_asked_to_step_up()
    {
        // demo-cli signs in with the password alone (amr pwd); demo-cli-mfa also takes the TOTP code (amr pwd, otp).
        var weak = await stack.DecideAsync(await stack.DelegatedTokenAsync("alice", "invoice-assistant"), "payments.pay",
            new { invoiceId = "INV-42", amount = 500, currency = "USD" });
        Assert.Equal(DecisionOutcome.RequireStepUp, weak.Decision);
        Assert.Equal(new StepUpChallenge("mfa", 600), weak.StepUp);

        var strong = await stack.DecideAsync(await stack.DelegatedTokenAsync("alice", "invoice-assistant", mfa: true), "payments.pay",
            new { invoiceId = "INV-42", amount = 50, currency = "USD" });
        Assert.Equal(DecisionOutcome.PermitWithObligations, strong.Decision);

        // Lower tiers don't ask: reading an invoice with a password sign-in is fine.
        Assert.Equal(DecisionOutcome.Permit, (await stack.DecideAsync(await stack.DelegatedTokenAsync("alice", "invoice-assistant"), "invoices.get",
            new { invoiceId = "INV-42" })).Decision);
    }

    [Fact]
    public async Task Consent_and_resource_relationships_come_from_openfga()
    {
        var bob = await stack.DelegatedTokenAsync("bob", "support-copilot");
        var carol = await stack.DelegatedTokenAsync("carol", "support-copilot");

        Assert.Equal(DecisionOutcome.Permit, (await stack.DecideAsync(bob, "kb.search", new { query = "vpn" })).Decision);
        Assert.Equal(DecisionOutcome.Deny, (await stack.DecideAsync(bob, "invoices.get", new { invoiceId = "INV-77" })).Decision);
        // carol's consent expired: the call asks her again (P2.6) rather than refusing outright.
        var expired = await stack.DecideAsync(carol, "kb.search", new { query = "printer" });
        Assert.Equal(DecisionOutcome.RequireConsent, expired.Decision);
        Assert.Equal("CONSENT.REQUIRED", expired.Reasons[0].Code);
    }

    [Fact]
    public async Task Visible_tools_and_batch_decisions_match_single_decisions()
    {
        var alice = await stack.DelegatedTokenAsync("alice", "invoice-assistant");
        using var pdp = stack.PdpClient(alice);

        var visible = await pdp.GetFromJsonAsync<JsonElement>("/v1/tools/visible");
        Assert.Equal(["email.send", "invoices.get", "mail.read", "payments.pay"], visible.GetProperty("tools").EnumerateArray().Select(t => t.GetString()!).Order());

        using var resp = await pdp.PostAsJsonAsync("/v1/decisions:batch", new
        {
            requests = new object[]
            {
                new { tool = "invoices.get", arguments = new { invoiceId = "INV-42" } },
                new { tool = "kb.search", arguments = new { query = "vpn" } }
            }
        });
        resp.EnsureSuccessStatusCode();
        var results = (await resp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("results").EnumerateArray().Select(r => r.GetProperty("decision").GetString()).ToList();
        Assert.Equal(["Permit", "Deny"], results);
    }

    [Fact]
    public async Task Grant_sync_revokes_a_grant_written_outside_the_manifests()
    {
        var services = stack.Pdp.Services;
        var client = services.GetRequiredService<OpenFgaClient>();
        var state = services.GetRequiredService<FgaState>();
        var registry = services.GetRequiredService<IRegistry>();
        var stray = new ClientTupleKey { User = "agent:report-bot", Relation = GrantSync.Relation, Object = "tool:email.send" };

        await client.Write(new ClientWriteRequest { Writes = [stray] },
            new ClientWriteOptions { StoreId = state.StoreId, AuthorizationModelId = state.ModelId }, TestContext.Current.CancellationToken);

        var (added, removed) = await services.GetRequiredService<GrantSync>()
            .SyncAsync(state.StoreId!, state.ModelId!, await registry.ListAgentsAsync(), TestContext.Current.CancellationToken);

        Assert.Equal(0, added);
        Assert.Equal(1, removed);
        var left = await client.Read(new ClientReadRequest { User = stray.User, Relation = stray.Relation, Object = stray.Object },
            new ClientReadOptions { StoreId = state.StoreId }, TestContext.Current.CancellationToken);
        Assert.Empty(left.Tuples);
    }

    [Fact]
    public async Task Every_decision_is_in_a_valid_audit_chain()
    {
        var bot = await stack.AgentTokenAsync("report-bot");
        var d = await stack.DecideAsync(bot, "invoices.get", new { invoiceId = "INV-77" });
        Assert.Equal(DecisionOutcome.Deny, d.Decision);

        using var admin = stack.PdpClient(await stack.AgentTokenAsync("gateway-admin"));
        var record = await admin.GetFromJsonAsync<JsonElement>($"/v1/audit/decisions/{d.DecisionId}");
        Assert.Equal("agent:report-bot", record.GetProperty("subject").GetString());
        var verify = await admin.GetFromJsonAsync<JsonElement>("/v1/audit/verify");
        Assert.True(verify.GetProperty("valid").GetBoolean());

        using var anonymous = stack.Pdp.CreateClient();
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync("/v1/audit/verify")).StatusCode);
    }
}
