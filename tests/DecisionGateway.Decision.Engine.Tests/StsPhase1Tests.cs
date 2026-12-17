using System.Net;
using System.Security.Cryptography;
using System.Text;
using DecisionGateway.Sts;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>Trusted external IdP (Keycloak-shaped tokens), persisted signing keys, downstream tool tokens.</summary>
public sealed class StsPhase1Tests
{
    private const string KeycloakIssuer = "http://localhost:8081/realms/gateway";
    private const string JwksUri = "http://keycloak:8080/realms/gateway/protocol/openid-connect/certs";

    private sealed class FakeIdp
    {
        public RsaSecurityKey Key { get; } = new(RSA.Create(2048)) { KeyId = "kc-1" };
        public int JwksCalls;

        public string Jwks()
        {
            var p = Key.Rsa.ExportParameters(false);
            return $$"""{"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":"{{Key.KeyId}}","n":"{{Base64UrlEncoder.Encode(p.Modulus)}}","e":"{{Base64UrlEncoder.Encode(p.Exponent)}}"}]}""";
        }

        public string Token(Dictionary<string, object> claims, string issuer = KeycloakIssuer, string audience = "agent-apps") =>
            new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
            {
                Issuer = issuer, Audience = audience, Expires = DateTime.UtcNow.AddMinutes(5), Claims = claims,
                SigningCredentials = new SigningCredentials(Key, SecurityAlgorithms.RsaSha256)
            });
    }

    private sealed class StubHandler(FakeIdp idp) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Interlocked.Increment(ref idp.JwksCalls);
            return Task.FromResult(request.RequestUri!.ToString() == JwksUri
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(idp.Jwks(), Encoding.UTF8, "application/json") }
                : new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }

    private sealed class Factory(FakeIdp idp) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(new StubHandler(idp));
    }

    private static (TokenService Sts, FakeIdp Idp) WithKeycloak()
    {
        var idp = new FakeIdp();
        var options = TokenServiceTests.Options_();
        options.TrustedIssuers = [new TrustedIssuer { Issuer = KeycloakIssuer, JwksUri = JwksUri }];
        var external = new ExternalIssuers(Options.Create(options), new Factory(idp), TimeProvider.System, NullLogger<ExternalIssuers>.Instance);
        return (TokenServiceTests.Sts(options, external), idp);
    }

    private static Dictionary<string, object> KeycloakClaims(string username = "alice") => new()
    {
        ["sub"] = Guid.NewGuid().ToString(),
        ["preferred_username"] = username,
        ["groups"] = new[] { "finance" },
        ["scope"] = "openid invoices.read payments.pay"
    };

    [Fact]
    public async Task Keycloak_user_token_is_exchanged_with_the_username_as_subject()
    {
        var (sts, idp) = WithKeycloak();
        var agent = sts.AuthenticateClient("invoice-assistant", "s1");

        var result = await sts.ExchangeAsync(agent, idp.Token(KeycloakClaims()), TokenService.AccessTokenType, null, null);
        var jwt = new JsonWebToken(result.AccessToken);

        Assert.Equal("user:alice", jwt.Subject);
        Assert.Equal("invoices.read payments.pay", result.Scope); // openid dropped: agent never had it
        Assert.Equal("""["finance"]""", jwt.GetPayloadValue<System.Text.Json.JsonElement>("groups").GetRawText());

        // Second exchange uses the cached JWKS.
        await sts.ExchangeAsync(agent, idp.Token(KeycloakClaims()), TokenService.AccessTokenType, null, null);
        Assert.Equal(1, idp.JwksCalls);
    }

    [Fact]
    public async Task The_users_tenant_comes_from_the_providers_tid_claim()
    {
        var (sts, idp) = WithKeycloak();
        // contoso's invoice-assistant may not act for a fabrikam user (P3.9): the tenant is read from the provider's token.
        var fabrikamUser = KeycloakClaims("frank");
        fabrikamUser["tid"] = "fabrikam";
        var cross = await Assert.ThrowsAsync<TokenError>(() => sts.ExchangeAsync(sts.AuthenticateClient("invoice-assistant", "s1"),
            idp.Token(fabrikamUser), TokenService.AccessTokenType, null, null));
        Assert.Contains("different tenants", cross.Message);

        // Without the claim, the user is the issuer's (here the STS's default) tenant, as before.
        var own = await sts.ExchangeAsync(sts.AuthenticateClient("invoice-assistant", "s1"), idp.Token(KeycloakClaims()), TokenService.AccessTokenType, null, null);
        Assert.Equal("contoso", new JsonWebToken(own.AccessToken).GetPayloadValue<string>("tid"));

        // A tid that is not a tenant name is refused, not passed on.
        var odd = KeycloakClaims();
        odd["tid"] = "Contoso Ltd";
        var bad = await Assert.ThrowsAsync<TokenError>(() => sts.ExchangeAsync(sts.AuthenticateClient("invoice-assistant", "s1"),
            idp.Token(odd), TokenService.AccessTokenType, null, null));
        Assert.Equal("invalid_grant", bad.Error);
    }

    [Theory]
    [InlineData("untrusted-issuer")]
    [InlineData("wrong-audience")]
    [InlineData("bad-username")]
    [InlineData("forged-signature")]
    public async Task Untrusted_or_malformed_external_tokens_are_rejected(string kind)
    {
        var (sts, idp) = WithKeycloak();
        var token = kind switch
        {
            "untrusted-issuer" => idp.Token(KeycloakClaims(), issuer: "http://evil.example/realms/gateway"),
            "wrong-audience" => idp.Token(KeycloakClaims(), audience: "some-other-app"),
            "bad-username" => idp.Token(KeycloakClaims("alice#member@group:x")),
            _ => new FakeIdp().Token(KeycloakClaims()) // same kid, different key
        };

        var ex = await Assert.ThrowsAsync<TokenError>(() =>
            sts.ExchangeAsync(sts.AuthenticateClient("invoice-assistant", "s1"), token, TokenService.AccessTokenType, null, null));
        Assert.Equal("invalid_grant", ex.Error);
    }

    [Fact]
    public async Task Signing_keys_persist_across_restarts_and_old_tokens_still_validate()
    {
        var dir = Directory.CreateTempSubdirectory("dg-keys-").FullName;
        try
        {
            var before = TokenServiceTests.Sts(TokenServiceTests.Options_(dir));
            var user = before.DevLogin("alice");

            var after = TokenServiceTests.Sts(TokenServiceTests.Options_(dir)); // "restart"
            var exchanged = await after.ExchangeAsync(after.AuthenticateClient("invoice-assistant", "s1"), user.AccessToken, TokenService.AccessTokenType, null, null);

            Assert.Equal(new JsonWebToken(user.AccessToken).Kid, new JsonWebToken(exchanged.AccessToken).Kid);
            Assert.Single(Directory.GetFiles(dir, "key-*.pem"));
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public async Task Tool_token_is_short_lived_audience_bound_and_carries_the_decision()
    {
        var sts = TokenServiceTests.Sts();
        var gateway = await sts.ExchangeAsync(sts.AuthenticateClient("invoice-assistant", "s1"), sts.DevLogin("alice").AccessToken, TokenService.AccessTokenType, null, "task_7");
        var pep = sts.AuthenticateClient("gateway-proxy", "s4");

        var tool = await sts.ToolTokenAsync(pep, gateway.AccessToken, TokenService.AccessTokenType, "tool:invoices-api", "invoices.read", "dec_abc123", null);
        var jwt = new JsonWebToken(tool.AccessToken);

        Assert.Equal(["tool:invoices-api"], jwt.Audiences);
        Assert.Equal(60, tool.ExpiresIn);
        Assert.Equal("user:alice", jwt.Subject);
        Assert.Equal("dec_abc123", jwt.GetPayloadValue<string>("decision_id"));
        Assert.Equal("task_7", jwt.GetPayloadValue<string>("task_id"));
        Assert.Equal("invoices.read", tool.Scope);
        Assert.Contains("agent:invoice-assistant", jwt.GetPayloadValue<System.Text.Json.JsonElement>("act").GetRawText());
    }

    [Fact]
    public async Task Tool_tokens_are_refused_for_other_audiences_clients_and_user_tokens()
    {
        var sts = TokenServiceTests.Sts();
        var user = sts.DevLogin("alice").AccessToken;
        var gateway = (await sts.ExchangeAsync(sts.AuthenticateClient("invoice-assistant", "s1"), user, TokenService.AccessTokenType, null, null)).AccessToken;
        var pep = sts.AuthenticateClient("gateway-proxy", "s4");
        var agent = sts.AuthenticateClient("invoice-assistant", "s1");

        var wrongAudience = await Assert.ThrowsAsync<TokenError>(() => sts.ToolTokenAsync(pep, gateway, TokenService.AccessTokenType, "tool:payments-mcp", null, "dec_1", null));
        var notAPep = await Assert.ThrowsAsync<TokenError>(() => sts.ToolTokenAsync(agent, gateway, TokenService.AccessTokenType, "tool:invoices-api", null, "dec_1", null));
        var userToken = await Assert.ThrowsAsync<TokenError>(() => sts.ToolTokenAsync(pep, user, TokenService.AccessTokenType, "tool:invoices-api", null, "dec_1", null));
        var noDecision = await Assert.ThrowsAsync<TokenError>(() => sts.ToolTokenAsync(pep, gateway, TokenService.AccessTokenType, "tool:invoices-api", null, null, null));

        Assert.Equal("invalid_target", wrongAudience.Error);
        Assert.Equal("unauthorized_client", notAPep.Error);
        Assert.Equal("invalid_grant", userToken.Error);
        Assert.Equal("invalid_request", noDecision.Error);
    }

    // ---- Sign-in strength for step-up (P2.3) ----------------------------------------------------------

    [Theory]
    [InlineData(new[] { "pwd" }, "pwd")]
    [InlineData(new[] { "pwd", "otp" }, "mfa")] // Keycloak's password grant with a TOTP code
    public async Task Keycloak_sign_in_methods_become_the_gateway_acr_and_travel_to_tool_tokens(string[] amr, string expected)
    {
        var (sts, idp) = WithKeycloak();
        var claims = KeycloakClaims();
        claims["acr"] = "1";
        claims["amr"] = amr;
        var gateway = await sts.ExchangeAsync(sts.AuthenticateClient("invoice-assistant", "s1"), idp.Token(claims), TokenService.AccessTokenType, null, null);
        var jwt = new JsonWebToken(gateway.AccessToken);

        Assert.Equal(expected, jwt.GetPayloadValue<string>("acr"));
        // No auth_time from the password grant: the user token's issue time stands in.
        Assert.InRange(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - jwt.GetPayloadValue<long>("auth_time"), 0, 5);

        var tool = await sts.ToolTokenAsync(sts.AuthenticateClient("gateway-proxy", "s4"), gateway.AccessToken, TokenService.AccessTokenType,
            "tool:invoices-api", "invoices.read", "dec_1", null);
        Assert.Equal(expected, new JsonWebToken(tool.AccessToken).GetPayloadValue<string>("acr"));
    }

    [Fact]
    public async Task The_providers_auth_time_is_kept_and_an_agent_chain_cannot_freshen_it()
    {
        var (sts, idp) = WithKeycloak();
        var signedIn = DateTimeOffset.UtcNow.AddMinutes(-30).ToUnixTimeSeconds();
        var claims = KeycloakClaims();
        claims["amr"] = new[] { "pwd", "otp" };
        claims["auth_time"] = signedIn;
        var first = await sts.ExchangeAsync(sts.AuthenticateClient("invoice-assistant", "s1"), idp.Token(claims), TokenService.AccessTokenType, null, null);
        Assert.Equal(signedIn, new JsonWebToken(first.AccessToken).GetPayloadValue<long>("auth_time"));

        // Agent-to-agent: the next agent's token keeps the user's original sign-in, never a newer one.
        var second = await sts.ExchangeAsync(sts.AuthenticateClient("support-copilot", "s2"), first.AccessToken, TokenService.AccessTokenType, "invoices.read", null);
        var jwt = new JsonWebToken(second.AccessToken);
        Assert.Equal(("mfa", signedIn), (jwt.GetPayloadValue<string>("acr"), jwt.GetPayloadValue<long>("auth_time")));
    }

    [Fact]
    public async Task Dev_login_says_how_the_user_signed_in()
    {
        var sts = TokenServiceTests.Sts();
        var agent = sts.AuthenticateClient("invoice-assistant", "s1");
        foreach (var (mfa, acr) in new[] { (false, "pwd"), (true, "mfa") })
        {
            var token = await sts.ExchangeAsync(agent, sts.DevLogin("alice", mfa).AccessToken, TokenService.AccessTokenType, null, null);
            Assert.Equal(acr, new JsonWebToken(token.AccessToken).GetPayloadValue<string>("acr"));
        }
    }
}
