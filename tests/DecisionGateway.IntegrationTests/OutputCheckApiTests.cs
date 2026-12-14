using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using DecisionGateway.Abstractions;

namespace DecisionGateway.IntegrationTests;

/// <summary>
/// The output check (P3.4) against the running STS and decision service: only an enforcement point may hand over a
/// tool's result, with the agent's token, for a decision made for that agent.
/// </summary>
[Trait("Category", "Integration")]
public sealed class OutputCheckApiTests(GatewayStack stack)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    private async Task<string> PepTokenAsync()
    {
        using var sts = stack.Sts.CreateClient();
        using var resp = await sts.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials", ["client_id"] = "gateway-proxy",
            ["client_secret"] = "dev-only-gateway-proxy-secret", ["scope"] = "gateway.pep"
        }), Ct);
        return (await resp.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("access_token").GetString()!;
    }

    private async Task<HttpResponseMessage> CheckAsync(string agentToken, string decisionId, string pep)
    {
        using var pdp = stack.Pdp.CreateClient();
        using var msg = new HttpRequestMessage(HttpMethod.Post, $"/v1/decisions/{decisionId}/output")
        {
            Content = JsonContent.Create(new
            {
                kind = "http",
                content = new { ticket = new { id = "TCK-902", queue = "support", from = "Lee Park", subject = "VPN drops", body = "The VPN client disconnects." } }
            })
        };
        // An enforcement point has checked the agent's proof already (as for decisions), so it forwards the token as is.
        msg.Headers.Authorization = new AuthenticationHeaderValue("DPoP", agentToken);
        msg.Headers.Add("X-Pep-Authorization", "Bearer " + pep);
        return await pdp.SendAsync(msg, Ct);
    }

    [Fact]
    public async Task An_enforcement_point_checks_a_result_for_the_agent_it_was_decided_for()
    {
        var bob = await stack.DelegatedTokenAsync("bob", "support-copilot");
        var decision = await stack.DecideAsync(bob, "tickets.get", new { ticketId = "TCK-902" });
        Assert.Equal(DecisionOutcome.PermitWithObligations, decision.Decision);
        Assert.Contains(decision.Obligations, o => o.Type == OutputObligations.Validate);
        var pep = await PepTokenAsync();

        // The agent itself (a valid token and proof, but no enforcement point): refused, or it could vouch for its own results.
        using (var agent = stack.PdpClient(bob))
        using (var resp = await agent.PostAsJsonAsync($"/v1/decisions/{decision.DecisionId}/output", new { kind = "http", content = new { ticket = new { id = "x", body = "y" } } }, Ct))
        {
            Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
            Assert.Equal("pep_required", (await resp.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("error").GetString());
        }

        using (var resp = await CheckAsync(bob, decision.DecisionId, pep))
        {
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            var check = (await resp.Content.ReadFromJsonAsync<OutputCheckResponse>(Json, Ct))!;
            Assert.Equal(OutputVerdict.Pass, check.Verdict);
            Assert.Equal("The VPN client disconnects.", (string?)check.Content!["ticket"]!["body"]);
            Assert.StartsWith("out_", check.CheckId);
        }

        // Another agent's token can't check bob's result.
        var alice = await stack.DelegatedTokenAsync("alice", "support-copilot");
        using (var resp = await CheckAsync(alice, decision.DecisionId, pep))
            Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
    }
}

/// <summary>P3.3: an agent reports content it read outside the gateway; its run is tainted, and nothing clears it.</summary>
[Trait("Category", "Integration")]
public sealed class RunTaintApiTests(GatewayStack stack)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task An_agents_report_taints_its_run_and_holds_a_payment()
    {
        var erin = await stack.DelegatedTokenAsync("erin", "invoice-assistant", mfa: true);
        var run = "it-taint-" + Guid.NewGuid().ToString("N")[..8];
        using var pdp = stack.PdpClient(erin);

        using (var bad = await pdp.PostAsJsonAsync("/v1/runs/taint", new { source = "<b>page</b>", runId = run }, Ct))
            Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);

        using (var resp = await pdp.PostAsJsonAsync("/v1/runs/taint", new { source = "web page", runId = run }, Ct))
        {
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            var body = await resp.Content.ReadFromJsonAsync<JsonElement>(Ct);
            Assert.True(body.GetProperty("tainted").GetBoolean());
            Assert.Equal("agent: web page", body.GetProperty("sources")[0].GetString());
        }

        using var decide = await pdp.PostAsJsonAsync("/v1/decisions", new
        {
            tool = "payments.pay", runId = run,
            arguments = new { invoiceId = "INV-42", amount = 100, currency = "USD" }
        }, Ct);
        var decision = (await decide.Content.ReadFromJsonAsync<DecisionResponse>(new JsonSerializerOptions(JsonSerializerDefaults.Web), Ct))!;
        Assert.Equal(DecisionOutcome.RequireApproval, decision.Decision);
        Assert.Contains(decision.Reasons, r => r.Code == "POLICY.TAINTED_RUN" && r.Message.Contains("agent: web page"));
    }
}
