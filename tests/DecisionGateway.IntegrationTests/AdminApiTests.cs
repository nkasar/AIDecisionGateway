using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using DecisionGateway.Abstractions;

namespace DecisionGateway.IntegrationTests;

/// <summary>
/// The admin portal's APIs on the decision service (P2.5), with real Keycloak sign-ins: carol reads the audit (audit.reader),
/// bob also operates kill switches (gateway.operator) once he has stepped up, alice has neither role.
/// </summary>
[Trait("Category", "Integration")]
public sealed class AdminApiTests(GatewayStack stack)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private HttpClient As(string token)
    {
        var c = stack.Pdp.CreateClient();
        c.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return c;
    }

    [Fact]
    public async Task Audit_readers_search_decisions_and_people_without_the_role_cannot()
    {
        var bot = await stack.AgentTokenAsync("report-bot");
        var d = await stack.DecideAsync(bot, "invoices.get", new { invoiceId = "INV-88" });

        using var carol = As(await stack.UserTokenAsync("carol"));
        var page = await carol.GetFromJsonAsync<JsonElement>("/v1/audit/decisions?agent=report-bot&limit=200", Ct);
        Assert.Contains(page.GetProperty("items").EnumerateArray(), r => r.GetProperty("decisionId").GetString() == d.DecisionId);
        var check = await carol.GetFromJsonAsync<JsonElement>($"/v1/audit/decisions/{d.DecisionId}/check", Ct);
        Assert.True(check.GetProperty("valid").GetBoolean());
        Assert.Equal(HttpStatusCode.BadRequest, (await carol.GetAsync("/v1/audit/decisions?outcome=Maybe", Ct)).StatusCode);

        var me = await carol.GetFromJsonAsync<JsonElement>("/v1/admin/me", Ct);
        Assert.Equal(("user:carol", true, false), (me.GetProperty("actor").GetString(), me.GetProperty("canReadAudit").GetBoolean(), me.GetProperty("canOperate").GetBoolean()));
        // Reading the audit doesn't let her touch a kill switch.
        Assert.Equal(HttpStatusCode.Forbidden, (await carol.PostAsJsonAsync("/v1/killswitch",
            new { scope = "Tool", target = "tickets.create", reason = "test" }, Ct)).StatusCode);

        using var alice = As(await stack.UserTokenAsync("alice"));
        Assert.Equal(HttpStatusCode.Forbidden, (await alice.GetAsync("/v1/audit/decisions", Ct)).StatusCode);
        // An agent's token is not a person's: the admin APIs refuse it too (with its DPoP proof; without one it is refused anyway).
        using var agent = stack.PdpClient(bot);
        Assert.Equal(HttpStatusCode.Forbidden, (await agent.GetAsync("/v1/audit/decisions", Ct)).StatusCode);
        using var stolen = As(bot);
        Assert.Equal(HttpStatusCode.Unauthorized, (await stolen.GetAsync("/v1/audit/decisions", Ct)).StatusCode);
    }

    [Fact]
    public async Task An_operator_steps_up_engages_a_kill_switch_with_a_reason_and_both_actions_are_audited()
    {
        var bobTickets = await stack.DelegatedTokenAsync("bob", "support-copilot");
        async Task<DecisionResponse> Ticket() => await stack.DecideAsync(bobTickets, "tickets.create", new { title = "VPN down", queue = "support" });
        var before = await Ticket();
        Assert.True(before.Decision != DecisionOutcome.Deny, string.Join("; ", before.Reasons.Select(r => r.Code + " " + r.Message)));

        // Password-only sign-in: asked to step up (RFC 9470), nothing engaged.
        using var bobPassword = As(await stack.UserTokenAsync("bob"));
        Assert.True((await bobPassword.GetFromJsonAsync<JsonElement>("/v1/admin/me", Ct)).GetProperty("stepUpToOperate").GetBoolean());
        var weak = await bobPassword.PostAsJsonAsync("/v1/killswitch", new { scope = "Tool", target = "tickets.create", reason = "incident 7" }, Ct);
        Assert.Equal(HttpStatusCode.Unauthorized, weak.StatusCode);
        Assert.Contains("insufficient_user_authentication", weak.Headers.WwwAuthenticate.ToString());
        Assert.Equal("mfa", (await weak.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("acr_values").GetString());

        using var bob = As(await stack.UserTokenAsync("bob", mfa: true));
        Assert.Equal(HttpStatusCode.BadRequest, (await bob.PostAsJsonAsync("/v1/killswitch", new { scope = "Tool", target = "tickets.create" }, Ct)).StatusCode);
        var engaged = await bob.PostAsJsonAsync("/v1/killswitch", new { scope = "Tool", target = "tickets.create", reason = "incident 7" }, Ct);
        engaged.EnsureSuccessStatusCode();
        var body = await engaged.Content.ReadFromJsonAsync<JsonElement>(Ct);
        Assert.Equal("user:bob", body.GetProperty("activatedBy").GetString());
        try
        {
            var stopped = await Ticket();
            Assert.Equal((DecisionOutcome.Deny, "KILLSWITCH.TOOL"), (stopped.Decision, stopped.Reasons[0].Code));
        }
        finally
        {
            Assert.Equal(HttpStatusCode.NoContent, (await bob.DeleteAsync("/v1/killswitch/Tool/tickets.create?reason=fixed", Ct)).StatusCode);
        }
        Assert.NotEqual(DecisionOutcome.Deny, (await Ticket()).Decision);

        using var carol = As(await stack.UserTokenAsync("carol"));
        var history = (await carol.GetFromJsonAsync<JsonElement>($"/v1/audit/decisions?tool={AuditKinds.KillSwitchTool}&user=bob", Ct))
            .GetProperty("items").EnumerateArray().Take(2).ToList();
        Assert.Equal(["KILLSWITCH.RELEASED", "KILLSWITCH.ENGAGED"], history.Select(r => r.GetProperty("reasons")[0].GetProperty("code").GetString()));
        Assert.Equal(["fixed", "incident 7"], history.Select(r => r.GetProperty("reasons")[0].GetProperty("message").GetString()));
        Assert.All(history, r => Assert.Equal(("admin", "tool:tickets.create"), (r.GetProperty("kind").GetString(), r.GetProperty("resource").GetString())));
        Assert.Equal(body.GetProperty("auditId").GetString(), history[1].GetProperty("decisionId").GetString());
    }

    [Fact]
    public async Task Scripts_with_the_admin_scope_still_work_without_a_person_signing_in()
    {
        using var admin = stack.PdpClient(await stack.AgentTokenAsync("gateway-admin"));
        var me = await admin.GetFromJsonAsync<JsonElement>("/v1/admin/me", Ct);
        Assert.Equal((true, true, false), (me.GetProperty("canReadAudit").GetBoolean(), me.GetProperty("canOperate").GetBoolean(), me.GetProperty("stepUpToOperate").GetBoolean()));
        Assert.Equal(HttpStatusCode.OK, (await admin.GetAsync("/v1/killswitch", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.DeleteAsync("/v1/killswitch/Agent/nobody", Ct)).StatusCode);
    }
}
