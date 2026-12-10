using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace DecisionGateway.IntegrationTests;

/// <summary>
/// The Cedar Policy stage in the running decision service (P2.7): decisions carry the policy trace, shadow policies
/// are recorded as "would deny", and the bundle's status, reload and rollback follow the operator rules.
/// </summary>
[Trait("Category", "Integration")]
public sealed class PolicyApiTests(GatewayStack stack)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private HttpClient As(string token)
    {
        var c = stack.Pdp.CreateClient();
        c.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return c;
    }

    [Fact]
    public async Task Decisions_go_through_the_shipped_policies_and_shadow_matches_are_recorded()
    {
        var bot = await stack.AgentTokenAsync("report-bot");
        var d = await stack.DecideAsync(bot, "invoices.get", new { invoiceId = "INV-42" });
        Assert.Equal("Permit", d.Decision.ToString());
        Assert.Contains(d.Stages, s => s.Stage == "Policy" && s.Detail!.Contains("shadow would deny: autonomous-confidential"));

        using var carol = As(await stack.UserTokenAsync("carol"));
        var record = await carol.GetFromJsonAsync<JsonElement>($"/v1/audit/decisions/{d.DecisionId}", Ct);
        var policy = record.GetProperty("policy");
        Assert.Equal("allow", policy.GetProperty("result").GetString());
        Assert.Equal("autonomous-confidential", policy.GetProperty("wouldDeny")[0].GetString());
        Assert.Equal("autonomous", policy.GetProperty("request").GetProperty("principal").GetProperty("attrs").GetProperty("autonomy").GetString());

        var status = await carol.GetFromJsonAsync<JsonElement>("/v1/admin/policy", Ct);
        Assert.True(status.GetProperty("enabled").GetBoolean());
        var active = status.GetProperty("status").GetProperty("active");
        Assert.StartsWith("dev-", active.GetProperty("version").GetString());
        Assert.Equal(5, active.GetProperty("policies").GetArrayLength());

        // The first load is in the audit chain as an operator record.
        var loads = await carol.GetFromJsonAsync<JsonElement>("/v1/audit/decisions?tool=gateway.policy&limit=200", Ct);
        Assert.Contains(loads.GetProperty("items").EnumerateArray(), r => r.GetProperty("reasons")[0].GetProperty("code").GetString() == "POLICY.BUNDLE_LOADED");
    }

    [Fact]
    public async Task Only_operators_who_stepped_up_reload_or_roll_back_the_bundle()
    {
        using var carol = As(await stack.UserTokenAsync("carol"));
        Assert.Equal(HttpStatusCode.Forbidden, (await carol.PostAsync("/v1/admin/policy/reload", null, Ct)).StatusCode);

        using var bobPassword = As(await stack.UserTokenAsync("bob"));
        var weak = await bobPassword.PostAsJsonAsync("/v1/admin/policy/rollback", new { reason = "test" }, Ct);
        Assert.Equal(HttpStatusCode.Unauthorized, weak.StatusCode);
        Assert.Contains("insufficient_user_authentication", weak.Headers.WwwAuthenticate.ToString());

        using var bob = As(await stack.UserTokenAsync("bob", mfa: true));
        var reload = await bob.PostAsync("/v1/admin/policy/reload", null, Ct);
        Assert.Equal(HttpStatusCode.OK, reload.StatusCode);
        Assert.False((await reload.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("changed").GetBoolean()); // same sources
        Assert.Equal(HttpStatusCode.BadRequest, (await bob.PostAsJsonAsync("/v1/admin/policy/rollback", new { reason = " " }, Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await bob.PostAsJsonAsync("/v1/admin/policy/rollback", new { reason = "nothing to go back to" }, Ct)).StatusCode);
    }
}
