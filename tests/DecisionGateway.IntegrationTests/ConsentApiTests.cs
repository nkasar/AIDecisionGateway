using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using DecisionGateway.Abstractions;

namespace DecisionGateway.IntegrationTests;

/// <summary>
/// The Consent Center (P2.6) against real OpenFGA and Keycloak: consents are tuples with the consent_valid condition,
/// so giving, narrowing and revoking them changes the very next decision, and revoking an agent stops its tokens.
/// Uses alice with support-copilot, which no other test relies on, and puts her consents back at the end.
/// </summary>
[Trait("Category", "Integration")]
public sealed class ConsentApiTests(GatewayStack stack)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly string[] SupportTools = ["invoices.get", "kb.search", "tickets.create", "tickets.get"];

    private HttpClient As(string token)
    {
        var c = stack.Pdp.CreateClient();
        c.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return c;
    }

    private async Task<DecisionResponse> SearchAsync(string token, string? runId = null)
    {
        using var pdp = stack.PdpClient(token);
        using var resp = await pdp.PostAsJsonAsync("/v1/decisions", new { tool = "kb.search", arguments = new { query = "vpn" }, runId }, Ct);
        resp.EnsureSuccessStatusCode();
        return (await resp.Content.ReadFromJsonAsync<DecisionResponse>(new JsonSerializerOptions(JsonSerializerDefaults.Web), Ct))!;
    }

    [Fact]
    public async Task Alice_gives_narrows_and_revokes_consent_and_each_change_applies_to_the_next_call()
    {
        using var alice = As(await stack.UserTokenAsync("alice"));
        var agent = await stack.DelegatedTokenAsync("alice", "support-copilot");

        // The seeded standing consent, and the agents she could allow (delegated agents only).
        var mine = await alice.GetFromJsonAsync<JsonElement>("/v1/me/consents", Ct);
        Assert.Equal("user:alice", mine.GetProperty("user").GetString());
        Assert.Contains(mine.GetProperty("consents").EnumerateArray(), c => c.GetProperty("agent").GetString() == "support-copilot"
            && c.GetProperty("tool").GetString() == "kb.search" && c.GetProperty("kind").GetString() == "Standing" && c.GetProperty("active").GetBoolean());
        Assert.Equal(["invoice-assistant", "support-copilot"], mine.GetProperty("agents").EnumerateArray().Select(a => a.GetProperty("id").GetString()!));
        Assert.Equal(DecisionOutcome.Permit, (await SearchAsync(agent)).Decision);

        // Revoke one tool: asked again at once.
        Assert.Equal(HttpStatusCode.NoContent, (await alice.DeleteAsync("/v1/me/consents/support-copilot/kb.search", Ct)).StatusCode);
        var asked = await SearchAsync(agent);
        Assert.Equal(DecisionOutcome.RequireConsent, asked.Decision);
        Assert.Equal(("support-copilot", "kb.search"), (asked.Consent!.Agent, asked.Consent.Tool));
        Assert.Equal(HttpStatusCode.NotFound, (await alice.DeleteAsync("/v1/me/consents/support-copilot/kb.search", Ct)).StatusCode);

        // A task-bound consent covers that task only.
        var task = await alice.PostAsJsonAsync("/v1/me/consents", new { agent = "support-copilot", tools = new[] { "kb.search" }, kind = "Task", task = "run-1" }, Ct);
        Assert.Equal(HttpStatusCode.OK, task.StatusCode);
        Assert.Equal(DecisionOutcome.Permit, (await SearchAsync(agent, "run-1")).Decision);
        Assert.Equal(DecisionOutcome.RequireConsent, (await SearchAsync(agent, "run-2")).Decision);
        Assert.Equal(DecisionOutcome.RequireConsent, (await SearchAsync(agent)).Decision);

        // Time-bound in the past is refused; a standing consent replaces the task-bound one.
        Assert.Equal(HttpStatusCode.BadRequest, (await alice.PostAsJsonAsync("/v1/me/consents",
            new { agent = "support-copilot", tools = new[] { "kb.search" }, kind = "TimeBound", expiresAt = DateTimeOffset.UtcNow.AddMinutes(-1) }, Ct)).StatusCode);
        var until = DateTimeOffset.UtcNow.AddHours(1);
        Assert.Equal(HttpStatusCode.OK, (await alice.PostAsJsonAsync("/v1/me/consents",
            new { agent = "support-copilot", tools = new[] { "kb.search" }, kind = "TimeBound", expiresAt = until }, Ct)).StatusCode);
        Assert.Equal(DecisionOutcome.Permit, (await SearchAsync(agent, "run-2")).Decision);
        var listed = (await alice.GetFromJsonAsync<JsonElement>("/v1/me/consents", Ct)).GetProperty("consents").EnumerateArray()
            .Single(c => c.GetProperty("agent").GetString() == "support-copilot" && c.GetProperty("tool").GetString() == "kb.search");
        Assert.Equal("TimeBound", listed.GetProperty("kind").GetString());
        Assert.Equal(until.ToUnixTimeSeconds(), listed.GetProperty("expiresAt").GetDateTimeOffset().ToUnixTimeSeconds());

        // Revoke the agent: every tool, and the token it holds stops working even after consent is given again.
        var all = await alice.PostAsJsonAsync("/v1/me/consents/support-copilot:revoke", new { reason = "test" }, Ct);
        Assert.Equal(HttpStatusCode.OK, all.StatusCode);
        Assert.Equal(SupportTools, (await all.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("tools").EnumerateArray().Select(t => t.GetString()!).Order());
        Assert.Equal(HttpStatusCode.OK, (await alice.PostAsJsonAsync("/v1/me/consents", new { agent = "support-copilot", tools = SupportTools, kind = "Standing" }, Ct)).StatusCode);
        var old = await SearchAsync(agent);
        Assert.Equal((DecisionOutcome.Deny, "CONSENT.TOKEN_REVOKED"), (old.Decision, old.Reasons[0].Code));
        await Task.Delay(1100, Ct);   // a token from the same second as the revocation is refused too
        Assert.Equal(DecisionOutcome.Permit, (await SearchAsync(await stack.DelegatedTokenAsync("alice", "support-copilot"))).Decision);

        // Every change is in the decision audit chain, for audit readers.
        using var carol = As(await stack.UserTokenAsync("carol"));
        var log = await carol.GetFromJsonAsync<JsonElement>("/v1/audit/decisions?tool=gateway.consent&user=alice&limit=200", Ct);
        var codes = log.GetProperty("items").EnumerateArray().Select(r => r.GetProperty("reasons")[0].GetProperty("code").GetString()).ToList();
        Assert.Contains("CONSENT.REVOKED", codes);
        Assert.Contains("CONSENT.AGENT_REVOKED", codes);
        Assert.Contains("CONSENT.GRANTED", codes);
    }

    [Fact]
    public async Task Consent_requests_are_checked_and_tier_3_tools_need_a_recent_mfa_sign_in()
    {
        using var alice = As(await stack.UserTokenAsync("alice"));
        async Task<(HttpStatusCode, string?)> Grant(HttpClient c, object body)
        {
            var r = await c.PostAsJsonAsync("/v1/me/consents", body, Ct);
            var text = await r.Content.ReadAsStringAsync(Ct);
            return (r.StatusCode, text.Length > 0 && JsonDocument.Parse(text).RootElement.TryGetProperty("code", out var code) ? code.GetString() : null);
        }

        Assert.Equal((HttpStatusCode.BadRequest, "CONSENT.UNKNOWN_AGENT"), await Grant(alice, new { agent = "report-bot", tools = new[] { "kb.search" } }));
        Assert.Equal((HttpStatusCode.BadRequest, "CONSENT.UNKNOWN_TOOL"), await Grant(alice, new { agent = "support-copilot", tools = new[] { "payments.pay" } }));
        Assert.Equal((HttpStatusCode.BadRequest, "CONSENT.INVALID"), await Grant(alice, new { agent = "support-copilot", tools = new[] { "kb.search" }, kind = "Task", task = "bad task!" }));
        Assert.Equal((HttpStatusCode.Unauthorized, "insufficient_user_authentication"), await Grant(alice, new { agent = "invoice-assistant", tools = new[] { "payments.pay" } }));

        using var aliceMfa = As(await stack.UserTokenAsync("alice", mfa: true));
        Assert.Equal((HttpStatusCode.OK, null), await Grant(aliceMfa, new { agent = "invoice-assistant", tools = new[] { "payments.pay" } }));

        // Agents can't use the Consent Center; admins review it, others can't.
        using var agentClient = As(await stack.AgentTokenAsync("report-bot"));
        Assert.Equal(HttpStatusCode.Unauthorized, (await agentClient.GetAsync("/v1/me/consents", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await alice.GetAsync("/v1/admin/consents", Ct)).StatusCode);
        using var carol = As(await stack.UserTokenAsync("carol"));
        var review = await carol.GetFromJsonAsync<JsonElement>("/v1/admin/consents?agent=invoice-assistant", Ct);
        Assert.Contains(review.EnumerateArray(), c => c.GetProperty("user").GetString() == "user:bob" && c.GetProperty("tool").GetString() == "payments.pay");
    }
}
