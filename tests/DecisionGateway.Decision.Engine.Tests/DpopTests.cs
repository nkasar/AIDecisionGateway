using System.Text;
using System.Text.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.Enforcement.Core;
using DecisionGateway.Registry.Client;
using DecisionGateway.Sts;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using static DecisionGateway.Decision.Engine.Tests.TestHarness;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>
/// DPoP (P2.8): proofs, token binding at the STS, the check every enforcement point runs, and the decision rule that
/// agents of tier 2 and up must use bound tokens.
/// </summary>
public sealed class DpopTests
{
    private const string Url = "http://mcp.test/mcp";
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    /// <summary>An access token shaped like the STS's (only its cnf claim is read by the check; the signature is the token validator's job).</summary>
    private static string TokenBoundTo(string? jkt)
    {
        static string B64(object o) => Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(o)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        object payload = jkt is null ? new { sub = "user:alice" } : new { sub = "user:alice", cnf = new { jkt } };
        return $"{B64(new { alg = "RS256", typ = "at+jwt" })}.{B64(payload)}.c2ln";
    }

    private static DpopCheck Check(string? authorization, string[] proofs, IDpopReplayCache? replay = null, string url = Url) =>
        Done(Dpop.CheckAsync(authorization, proofs, "POST", url, Now, replay ?? new InMemoryDpopReplayCache()));

    /// <summary>The in-memory replay cache answers at once, so its checks need no waiting.</summary>
    private static DpopCheck Done(ValueTask<DpopCheck> check)
    {
        Assert.True(check.IsCompleted);
        return check.Result;
    }

    [Fact]
    public void A_proof_from_the_key_validates_and_names_the_key()
    {
        using var key = new DpopKey();
        var token = TokenBoundTo(key.Thumbprint);
        var proof = DpopProof.Validate(key.CreateProof("POST", Url + "?x=1#f", token, Now), "POST", Url, Now, token);
        Assert.True(proof.Valid, proof.Error);
        Assert.Equal(key.Thumbprint, proof.Thumbprint);
        Assert.Equal(43, key.Thumbprint.Length); // base64url SHA-256
    }

    [Theory]
    [InlineData("GET", Url, 0, null, "another HTTP method")]
    [InlineData("POST", "http://other.test/mcp", 0, null, "another URL")]
    [InlineData("POST", Url, -120, null, "too old")]
    [InlineData("POST", Url, 90, null, "too old or from the future")]
    [InlineData("POST", Url, 0, "another-token", "ath")]
    public void Proofs_for_another_request_time_or_token_are_refused(string method, string url, int ageSeconds, string? otherToken, string error)
    {
        using var key = new DpopKey();
        var token = TokenBoundTo(key.Thumbprint);
        var proof = key.CreateProof(method, url, otherToken ?? token, Now.AddSeconds(ageSeconds));
        var result = DpopProof.Validate(proof, "POST", Url, Now, token);
        Assert.False(result.Valid);
        Assert.Contains(error, result.Error);
    }

    [Fact]
    public void Tampered_or_malformed_proofs_are_refused()
    {
        using var key = new DpopKey();
        var parts = key.CreateProof("POST", Url, now: Now).Split('.');
        string Payload(object claims) => Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(claims)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        var changed = $"{parts[0]}.{Payload(new { jti = "x", htm = "POST", htu = "http://evil.test/mcp", iat = Now.ToUnixTimeSeconds() })}.{parts[2]}";
        Assert.Contains("signature", DpopProof.Validate(changed, "POST", "http://evil.test/mcp", Now).Error);

        var header = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(Encoding.UTF8.GetString(Convert.FromBase64String(Pad(parts[0]))))!;
        string WithHeader(Action<Dictionary<string, object>> change)
        {
            var h = header.ToDictionary(kv => kv.Key, kv => (object)kv.Value);
            change(h);
            return $"{Payload(h)}.{parts[1]}.{parts[2]}";
        }
        Assert.Contains("typ", DpopProof.Validate(WithHeader(h => h["typ"] = "JWT"), "POST", Url, Now).Error);
        Assert.Contains("ES256", DpopProof.Validate(WithHeader(h => h["alg"] = "none"), "POST", Url, Now).Error);
        Assert.Contains("private key", DpopProof.Validate(WithHeader(h =>
        {
            var jwk = JsonSerializer.Deserialize<Dictionary<string, object>>(header["jwk"].GetRawText())!;
            jwk["d"] = "AAAA";
            h["jwk"] = jwk;
        }), "POST", Url, Now).Error);
        Assert.False(DpopProof.Validate("not-a-jwt", "POST", Url, Now).Valid);
        Assert.False(DpopProof.Validate("a.b.c", "POST", Url, Now).Valid);
    }

    private static string Pad(string s)
    {
        var b = s.Replace('-', '+').Replace('_', '/');
        return b.PadRight(b.Length + (4 - b.Length % 4) % 4, '=');
    }

    [Fact]
    public void Bound_tokens_need_the_dpop_scheme_and_one_unused_proof_from_their_key()
    {
        using var key = new DpopKey();
        var token = TokenBoundTo(key.Thumbprint);
        var replay = new InMemoryDpopReplayCache();

        var ok = Check($"DPoP {token}", [key.CreateProof("POST", Url, token, Now)], replay);
        Assert.True(ok.Ok, ok.Description);
        Assert.Equal((token, "DPoP", key.Thumbprint), (ok.Token, ok.Scheme, ok.Thumbprint));

        Assert.Equal(Dpop.InvalidToken, Check($"Bearer {token}", []).Error);                     // a stolen bound token as Bearer
        Assert.Equal(Dpop.InvalidProof, Check($"DPoP {token}", []).Error);                       // no proof
        using var thief = new DpopKey();
        Assert.Contains("different key", Check($"DPoP {token}", [thief.CreateProof("POST", Url, token, Now)]).Description); // the thief's own key
        var once = key.CreateProof("POST", Url, token, Now);
        Assert.True(Check($"DPoP {token}", [once], replay).Ok);
        Assert.Contains("already used", Check($"DPoP {token}", [once], replay).Description);     // a captured proof replayed
        Assert.Equal(Dpop.InvalidProof, Check($"DPoP {token}", [key.CreateProof("POST", Url, token, Now), key.CreateProof("POST", Url, token, Now)]).Error);
    }

    [Fact]
    public void Unbound_tokens_keep_working_as_bearer_tokens_but_not_with_the_dpop_scheme()
    {
        var token = TokenBoundTo(null);
        Assert.Equal((true, "Bearer", (string?)null), (Check($"Bearer {token}", []).Ok, Check($"Bearer {token}", []).Scheme, Check($"Bearer {token}", []).Thumbprint));
        Assert.Equal(Dpop.InvalidToken, Check($"DPoP {token}", []).Error);
        using var key = new DpopKey();
        Assert.Equal(Dpop.InvalidProof, Check($"Bearer {token}", [key.CreateProof("POST", Url, token, Now)]).Error);
        Assert.Equal(Dpop.InvalidToken, Check(null, []).Error);
        Assert.Equal(Dpop.InvalidToken, Check("Basic abc", []).Error);
    }

    [Fact]
    public void Each_enforcement_point_checks_once_per_request_and_answers_with_a_dpop_challenge()
    {
        using var key = new DpopKey();
        var token = TokenBoundTo(key.Thumbprint);
        var guard = new DpopGuard(new InMemoryDpopReplayCache(), TimeProvider.System);
        var http = new DefaultHttpContext();
        http.Request.Method = "POST";
        http.Request.Scheme = "http";
        http.Request.Host = new HostString("proxy.test");
        http.Request.Path = "/tools/invoices/INV-42";
        http.Request.Headers.Authorization = $"DPoP {token}";
        http.Request.Headers[Dpop.Header] = key.CreateProof("POST", "http://proxy.test/tools/invoices/INV-42", token);
        Assert.True(Done(guard.CheckAsync(http)).Ok);
        Assert.True(Done(guard.CheckAsync(http)).Ok); // the same request asks twice (authentication, then the handler): not a replay

        DpopGuard.StripProof(http.Request);
        Assert.False(http.Request.Headers.ContainsKey(Dpop.Header)); // never forwarded to the tool

        var stolen = new DefaultHttpContext();
        stolen.Request.Method = "POST";
        stolen.Request.Headers.Authorization = $"Bearer {token}";
        var refused = EnforcementResult.Unauthorized(Done(guard.CheckAsync(stolen)));
        Assert.Equal((401, Dpop.InvalidToken), (refused.StatusCode, refused.Error));
        Assert.StartsWith("DPoP error=\"invalid_token\"", refused.WwwAuthenticate);
        Assert.Contains("algs=\"ES256\"", refused.WwwAuthenticate);
    }

    // ---- Nonces (P3.7, RFC 9449 section 8) ----------------------------------------------------------

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static DpopNonces Nonces(TimeProvider clock, string? key = "dev-only-nonce-key") =>
        new(Options.Create(new DpopNonceOptions { Required = true, Key = key, WindowSeconds = 300 }), clock);

    [Fact]
    public void Nonces_are_shared_by_replicas_and_expire_after_two_windows()
    {
        var clock = new Clock(new DateTimeOffset(2026, 12, 14, 9, 0, 0, TimeSpan.Zero));
        DpopNonces a = Nonces(clock), b = Nonces(clock);
        var nonce = a.Current();
        Assert.True(b.IsValid(nonce));                                     // another replica, same key
        Assert.False(Nonces(clock, key: "other").IsValid(nonce));
        Assert.False(Nonces(clock, key: null).IsValid(nonce));             // no key: this process only
        clock.Now = clock.Now.AddSeconds(300);
        Assert.NotEqual(nonce, a.Current());
        Assert.True(a.IsValid(nonce));                                     // the previous window still works
        clock.Now = clock.Now.AddSeconds(300);
        Assert.False(a.IsValid(nonce));
        Assert.False(a.IsValid(null));
        Assert.False(a.IsValid("not-a-nonce"));
    }

    [Fact]
    public void When_nonces_are_required_a_proof_needs_a_current_one()
    {
        using var key = new DpopKey();
        var token = TokenBoundTo(key.Thumbprint);
        var nonces = Nonces(TimeProvider.System);
        var replay = new InMemoryDpopReplayCache();
        DpopCheck Ask(string proof) => Done(Dpop.CheckAsync($"DPoP {token}", [proof], "POST", Url, Now, replay, nonces.IsValid));

        Assert.Equal(Dpop.UseNonce, Ask(key.CreateProof("POST", Url, token, Now)).Error);
        Assert.Equal(Dpop.UseNonce, Ask(key.CreateProof("POST", Url, token, Now, nonce: "made-up")).Error);
        var ok = Ask(key.CreateProof("POST", Url, token, Now, nonce: nonces.Current()));
        Assert.True(ok.Ok, ok.Description);

        var guard = new DpopGuard(replay, TimeProvider.System, nonces);
        Assert.Equal(nonces.Current(), guard.CurrentNonce);
        Assert.Null(new DpopGuard(replay, TimeProvider.System).CurrentNonce);
        var refused = EnforcementResult.Unauthorized(Ask(key.CreateProof("POST", Url, token, Now)));
        Assert.StartsWith("DPoP error=\"use_dpop_nonce\"", refused.WwwAuthenticate);
    }

    /// <summary>An MCP endpoint that wants nonces, and an STS that binds tokens.</summary>
    private sealed class NonceServer(DpopNonces nonces) : HttpMessageHandler
    {
        public List<(string? Nonce, string Body)> Calls { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.RequestUri!.AbsolutePath == "/connect/token")
                return new HttpResponseMessage(System.Net.HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"access_token":"tok-1","token_type":"DPoP","expires_in":300}""", Encoding.UTF8, "application/json")
                };
            var proof = DpopProof.Validate(request.Headers.GetValues(Dpop.Header).Single(), "POST", request.RequestUri.ToString(), DateTimeOffset.UtcNow, "tok-1");
            Calls.Add((proof.Nonce, await request.Content!.ReadAsStringAsync(ct)));
            var response = nonces.IsValid(proof.Nonce)
                ? new HttpResponseMessage(System.Net.HttpStatusCode.OK)
                : new HttpResponseMessage(System.Net.HttpStatusCode.Unauthorized);
            if (!nonces.IsValid(proof.Nonce))
                response.Headers.WwwAuthenticate.ParseAdd(Dpop.Challenge(Dpop.UseNonce, "Sign the DPoP proof with the nonce in the DPoP-Nonce header."));
            response.Headers.Add(Dpop.NonceHeader, nonces.Current());
            return response;
        }
    }

    [Fact]
    public async Task The_sdk_retries_once_with_the_servers_nonce_and_then_uses_it_up_front()
    {
        var nonces = Nonces(TimeProvider.System);
        var server = new NonceServer(nonces);
        var tokens = new DecisionGateway.Sdk.GatewayTokenProvider(new HttpClient(server),
            new DecisionGateway.Sdk.GatewayAgentOptions { StsTokenUrl = "http://sts/connect/token", ClientId = "invoice-assistant", ClientSecret = "x", UseDpop = true });
        using var mcp = new HttpClient(new DecisionGateway.Sdk.GatewayHttpHandler(tokens) { InnerHandler = server });
        var ct = TestContext.Current.CancellationToken;

        using (var first = await mcp.PostAsync("http://mcp.test/mcp", new StringContent("""{"id":1}"""), ct))
            Assert.Equal(System.Net.HttpStatusCode.OK, first.StatusCode);
        Assert.Equal([(null, """{"id":1}"""), (nonces.Current(), """{"id":1}""")], server.Calls);   // refused, then the same body again

        using (var second = await mcp.PostAsync("http://mcp.test/mcp", new StringContent("""{"id":2}"""), ct))
            Assert.Equal(System.Net.HttpStatusCode.OK, second.StatusCode);
        Assert.Equal(3, server.Calls.Count);                                                          // nonce known: no retry
    }

    // ---- STS ---------------------------------------------------------------------------------------

    private static TokenService StsWith(params AgentDescriptor[] agents)
    {
        var o = Options.Create(TokenServiceTests.Options_());
        var registry = new JsonFileRegistry(agents, []);
        return new TokenService(o, new SigningKeyStore(o), TimeProvider.System, null, registry, registry);
    }

    private static AgentDescriptor Agent(string id, int tier, bool? requireDpop = null) =>
        new() { Id = id, Owner = "group:x", Status = LifecycleStatus.Approved, RiskTier = tier, RequireDpop = requireDpop };

    [Fact]
    public async Task The_sts_refuses_unbound_tokens_to_agents_of_tier_2_and_up_unless_their_manifest_says_otherwise()
    {
        var ct = TestContext.Current.CancellationToken;
        var sts = StsWith(Agent("invoice-assistant", 3), Agent("support-copilot", 2, requireDpop: false), Agent("report-bot", 1, requireDpop: true));

        var e = await Assert.ThrowsAsync<TokenError>(() => sts.CheckAgentAsync(sts.AuthenticateClient("invoice-assistant", "s1"), ct: ct));
        Assert.Equal(Dpop.InvalidProof, e.Error);
        await sts.CheckAgentAsync(sts.AuthenticateClient("invoice-assistant", "s1"), "jkt", ct);
        await sts.CheckAgentAsync(sts.AuthenticateClient("support-copilot", "s2"), ct: ct);              // opted out
        await Assert.ThrowsAsync<TokenError>(() => sts.CheckAgentAsync(sts.AuthenticateClient("report-bot", "s3"), ct: ct)); // opted in
        await sts.CheckAgentAsync(sts.AuthenticateClient("gateway-proxy", "s4"), ct: ct);                // not an agent

        Assert.True(Dpop.RequiredFor(Agent("a", 2)));
        Assert.False(Dpop.RequiredFor(Agent("a", 1)));
    }

    [Fact]
    public async Task Tokens_issued_with_a_proof_are_bound_to_its_key()
    {
        var sts = TokenServiceTests.Sts();
        var user = sts.DevLogin("alice");
        var bound = await sts.ExchangeAsync(sts.AuthenticateClient("invoice-assistant", "s1"), user.AccessToken, TokenService.AccessTokenType, null, null, "key-1");
        Assert.True(bound.Bound);
        Assert.Equal("key-1", Dpop.ThumbprintOf(bound.AccessToken));
        Assert.Equal("{\"jkt\":\"key-1\"}", new JsonWebToken(bound.AccessToken).GetPayloadValue<JsonElement>("cnf").GetRawText());

        var bot = sts.ClientCredentials(sts.AuthenticateClient("report-bot", "s3"), null, null, "key-2");
        Assert.Equal((true, "key-2"), (bot.Bound, Dpop.ThumbprintOf(bot.AccessToken)));

        var bearer = sts.ClientCredentials(sts.AuthenticateClient("report-bot", "s3"), null);
        Assert.Equal((false, (string?)null), (bearer.Bound, Dpop.ThumbprintOf(bearer.AccessToken)));

        // A tool token minted by a proxy is not bound: it lives 60 seconds and only one tool accepts it.
        var tool = await sts.ToolTokenAsync(sts.AuthenticateClient("gateway-proxy", "s4"), bound.AccessToken, TokenService.AccessTokenType,
            "tool:invoices-api", null, "dec_1", null);
        Assert.False(tool.Bound);
    }

    // ---- Decisions ----------------------------------------------------------------------------------

    [Fact]
    public async Task Agents_that_need_dpop_are_denied_with_an_unbound_token_and_others_are_not()
    {
        var h = new TestHarness();
        var ct = TestContext.Current.CancellationToken;
        var unbound = Delegated("alice", "invoice-assistant", "invoices.read") with { DpopThumbprint = null };
        var refused = await h.Engine.DecideAsync(Call("invoices.get", new { invoiceId = "INV-42" }), unbound, ct);
        Assert.Equal((DecisionOutcome.Deny, "DPOP.REQUIRED"), (refused.Decision, refused.Reasons[0].Code));

        Assert.Equal(DecisionOutcome.Permit,
            (await h.Engine.DecideAsync(Call("invoices.get", new { invoiceId = "INV-42" }), Delegated("alice", "invoice-assistant", "invoices.read"), ct)).Decision);
        var bot = Autonomous("report-bot", "invoices.read") with { DpopThumbprint = null };   // tier 1: Bearer is fine
        Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(Call("invoices.get", new { invoiceId = "INV-42" }), bot, ct)).Decision);
    }
}
