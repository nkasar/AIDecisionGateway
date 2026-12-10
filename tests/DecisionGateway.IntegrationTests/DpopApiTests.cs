using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using DecisionGateway.Abstractions;

namespace DecisionGateway.IntegrationTests;

/// <summary>
/// DPoP (P2.8) against the running STS and decision service: tokens bound to the agent's key, a captured token or
/// proof refused, and enforcement points trusted to have checked the proof for tokens they forward.
/// </summary>
[Trait("Category", "Integration")]
public sealed class DpopApiTests(GatewayStack stack)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly object InvoiceCall = new { tool = "invoices.get", arguments = new { invoiceId = "INV-42" } };

    private async Task<(HttpStatusCode Status, string? Error, string? Decision)> DecideAsync(string token, string scheme, string? proof,
        Action<HttpRequestMessage>? extra = null)
    {
        using var pdp = stack.Pdp.CreateClient();
        using var msg = new HttpRequestMessage(HttpMethod.Post, "/v1/decisions") { Content = JsonContent.Create(InvoiceCall) };
        msg.Headers.Authorization = new AuthenticationHeaderValue(scheme, token);
        if (proof is not null) msg.Headers.Add(Dpop.Header, proof);
        extra?.Invoke(msg);
        using var resp = await pdp.SendAsync(msg, Ct);
        var body = await resp.Content.ReadAsStringAsync(Ct);
        var json = body.Length > 0 ? JsonDocument.Parse(body).RootElement : default;
        return (resp.StatusCode,
            resp.StatusCode == HttpStatusCode.Unauthorized ? System.Text.RegularExpressions.Regex.Match(resp.Headers.WwwAuthenticate.ToString(), "error=\"([^\"]+)\"").Groups[1].Value : null,
            json.ValueKind == JsonValueKind.Object && json.TryGetProperty("decision", out var d) ? d.GetString() : null);
    }

    private static string Url(string path) => "http://localhost" + path;

    [Fact]
    public async Task The_sts_binds_tokens_to_the_proof_key_and_advertises_dpop()
    {
        var token = await stack.DelegatedTokenAsync("alice", "invoice-assistant");
        Assert.Equal(stack.KeyOf(token)!.Thumbprint, Dpop.ThumbprintOf(token));

        using var sts = stack.Sts.CreateClient();
        var discovery = await sts.GetFromJsonAsync<JsonElement>("/.well-known/openid-configuration", Ct);
        Assert.Equal("ES256", discovery.GetProperty("dpop_signing_alg_values_supported")[0].GetString());

        // A proof for another URL, or one used twice, is refused at the token endpoint.
        using var key = new DpopKey();
        async Task<(HttpStatusCode, string?)> Ask(string proof)
        {
            using var msg = new HttpRequestMessage(HttpMethod.Post, "/connect/token")
            {
                Content = new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    ["grant_type"] = "client_credentials", ["client_id"] = "report-bot", ["client_secret"] = GatewayStack.Secrets["report-bot"]
                })
            };
            msg.Headers.Add(Dpop.Header, proof);
            using var resp = await sts.SendAsync(msg, Ct);
            var body = await resp.Content.ReadFromJsonAsync<JsonElement>(Ct);
            return (resp.StatusCode, body.TryGetProperty("error", out var e) ? e.GetString() : body.GetProperty("token_type").GetString());
        }
        Assert.Equal((HttpStatusCode.BadRequest, Dpop.InvalidProof), await Ask(key.CreateProof("POST", "http://evil.test/connect/token")));
        var proof = key.CreateProof("POST", Url("/connect/token"));
        Assert.Equal((HttpStatusCode.OK, "DPoP"), await Ask(proof));
        Assert.Equal((HttpStatusCode.BadRequest, Dpop.InvalidProof), await Ask(proof));
    }

    [Fact]
    public async Task A_captured_token_or_proof_is_useless_without_the_agents_key()
    {
        var token = await stack.DelegatedTokenAsync("alice", "invoice-assistant");
        var key = stack.KeyOf(token)!;

        var proof = key.CreateProof("POST", Url("/v1/decisions"), token);
        Assert.Equal((HttpStatusCode.OK, null, "Permit"), await DecideAsync(token, "DPoP", proof));
        Assert.Equal((HttpStatusCode.Unauthorized, Dpop.InvalidProof, null), await DecideAsync(token, "DPoP", proof));   // replayed
        Assert.Equal((HttpStatusCode.Unauthorized, Dpop.InvalidToken, null), await DecideAsync(token, "Bearer", null));  // as a bearer token
        Assert.Equal((HttpStatusCode.Unauthorized, Dpop.InvalidProof, null), await DecideAsync(token, "DPoP", null));    // no proof
        using var thief = new DpopKey();
        Assert.Equal((HttpStatusCode.Unauthorized, Dpop.InvalidProof, null),
            await DecideAsync(token, "DPoP", thief.CreateProof("POST", Url("/v1/decisions"), token)));               // the thief's key
        Assert.Equal((HttpStatusCode.Unauthorized, Dpop.InvalidProof, null),
            await DecideAsync(token, "DPoP", key.CreateProof("POST", Url("/v1/tools/visible"), token)));            // proof for another URL

        // A forged enforcement point header doesn't skip the check; a real enforcement point's does (it checked the proof).
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await DecideAsync(token, "DPoP", null, m => m.Headers.Add("X-Pep-Authorization", "Bearer forged"))).Status);
        using var sts = stack.Sts.CreateClient();
        var pep = (await (await sts.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials", ["client_id"] = "gateway-mcp-proxy",
            ["client_secret"] = "dev-only-gateway-mcp-proxy-secret", ["scope"] = "gateway.pep"
        }), Ct)).Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("access_token").GetString();
        Assert.Equal((HttpStatusCode.OK, null, "Permit"),
            await DecideAsync(token, "DPoP", null, m => m.Headers.Add("X-Pep-Authorization", "Bearer " + pep)));
    }

    [Fact]
    public async Task Agents_of_tier_2_and_up_are_denied_with_an_unbound_token_and_tier_1_agents_are_not()
    {
        var unbound = await stack.DelegatedTokenAsync("alice", "invoice-assistant", dpop: false);
        Assert.Null(Dpop.ThumbprintOf(unbound));
        var denied = await stack.DecideAsync(unbound, "invoices.get", new { invoiceId = "INV-42" });
        Assert.Equal((DecisionOutcome.Deny, "DPOP.REQUIRED"), (denied.Decision, denied.Reasons[0].Code));

        var bot = await stack.AgentTokenAsync("report-bot", dpop: false);
        Assert.Equal(DecisionOutcome.Permit, (await stack.DecideAsync(bot, "invoices.get", new { invoiceId = "INV-42" })).Decision);
    }
}
