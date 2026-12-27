using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using DecisionGateway.Abstractions;
using DecisionGateway.Sts;
using DecisionGateway.Sdk.AspNetCore;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace DecisionGateway.Decision.Engine.Tests.Security;

/// <summary>Builds forged JWTs: a real token's header and payload, changed, re-signed (or not) by whoever the attacker is.</summary>
internal static class Forge
{
    public static string B64(byte[] bytes) => Base64UrlEncoder.Encode(bytes);
    public static string B64(JsonNode node) => B64(Encoding.UTF8.GetBytes(node.ToJsonString()));

    public static JsonObject Part(string token, int index) => JsonNode.Parse(Base64UrlEncoder.Decode(token.Split('.')[index]))!.AsObject();

    public static string Unsigned(JsonObject header, JsonObject payload) => $"{B64(header)}.{B64(payload)}.";

    public static string Rs256(JsonObject header, JsonObject payload, RSA key)
    {
        var input = $"{B64(header)}.{B64(payload)}";
        return $"{input}.{B64(key.SignData(Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))}";
    }

    public static string Hs256(JsonObject header, JsonObject payload, byte[] secret)
    {
        var input = $"{B64(header)}.{B64(payload)}";
        return $"{input}.{B64(HMACSHA256.HashData(secret, Encoding.ASCII.GetBytes(input)))}";
    }

    public static JsonObject Jwk(RSA key)
    {
        var p = key.ExportParameters(false);
        return new JsonObject { ["kty"] = "RSA", ["n"] = Base64UrlEncoder.Encode(p.Modulus), ["e"] = Base64UrlEncoder.Encode(p.Exponent) };
    }

    public static JsonObject With(this JsonObject o, string name, JsonNode? value)
    {
        var copy = o.DeepClone().AsObject();
        if (value is null) copy.Remove(name); else copy[name] = value;
        return copy;
    }

    /// <summary>
    /// The ways to make a token the attacker didn't get from the issuer. <paramref name="real"/> is a genuine token;
    /// <paramref name="issuerKey"/> the issuer's key pair, used only for attacks that only need its public half, or for
    /// tokens the issuer could have signed but must still be refused (expired, wrong type, wrong issuer).
    /// </summary>
    public static string Attack(string name, string real, RSA issuerKey, bool issuerSigns = false)
    {
        var header = Part(real, 0);
        var payload = Part(real, 1);
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        using var attacker = RSA.Create(2048);
        var publicPem = Encoding.ASCII.GetBytes(issuerKey.ExportSubjectPublicKeyInfoPem());
        return name switch
        {
            // Algorithm confusion.
            "alg-none" => Unsigned(header.With("alg", "none"), payload),
            "alg-none-mixed-case" => Unsigned(header.With("alg", "nOnE"), payload),
            "hs256-with-the-public-key-pem" => Hs256(header.With("alg", "HS256"), payload, publicPem),
            "hs256-with-the-public-key-modulus" => Hs256(header.With("alg", "HS256"), payload, issuerKey.ExportParameters(false).Modulus!),
            "hs256-with-an-empty-key-and-kid-traversal" => Hs256(header.With("alg", "HS256").With("kid", "../../../../dev/null"), payload, new byte[32]),
            "ps256-by-the-attacker" => Rs256(header.With("alg", "PS256"), payload, attacker),
            // Keys the attacker controls.
            "attacker-key-same-kid" => Rs256(header, payload, attacker),
            "attacker-key-embedded-jwk" => Rs256(header.With("jwk", Jwk(attacker)), payload, attacker),
            "attacker-key-via-jku" => Rs256(header.With("jku", "http://evil.example/jwks.json").With("kid", "evil"), payload, attacker),
            "attacker-key-via-x5u" => Rs256(header.With("x5u", "http://evil.example/cert.pem"), payload, attacker),
            // A genuine token, changed.
            "scope-added-signature-kept" => $"{B64(header)}.{B64(payload.With("scope", payload["scope"] + " email.send payments.pay"))}.{real.Split('.')[2]}",
            "subject-changed-signature-kept" => $"{B64(header)}.{B64(payload.With("sub", "user:bob"))}.{real.Split('.')[2]}",
            "tenant-changed-signature-kept" => $"{B64(header)}.{B64(payload.With("tid", "fabrikam"))}.{real.Split('.')[2]}",
            "signature-stripped" => $"{real.Split('.')[0]}.{real.Split('.')[1]}.",
            "signature-truncated" => real[..^8],
            // Signed by the issuer's own key, but not a token it would accept here.
            "expired" => Rs256(header, payload.With("iat", now - 7200).With("nbf", now - 7200).With("exp", now - 3600), issuerKey),
            "not-yet-valid" => Rs256(header, payload.With("nbf", now + 3600).With("exp", now + 7200), issuerKey),
            "no-expiry" => Rs256(header, payload.With("exp", null), issuerKey),
            "another-issuer" => Rs256(header, payload.With("iss", "https://evil.example"), issuerKey),
            "another-audience" => Rs256(header, payload.With("aud", "tool:invoices-api"), issuerKey),
            "not-an-access-token" => Rs256(header.With("typ", "JWT"), payload, issuerKey),
            _ => throw new ArgumentException($"Unknown attack {name}", nameof(name))
        };
    }

    public static readonly string[] Forgeries =
    [
        "alg-none", "alg-none-mixed-case", "hs256-with-the-public-key-pem", "hs256-with-the-public-key-modulus",
        "hs256-with-an-empty-key-and-kid-traversal", "ps256-by-the-attacker", "attacker-key-same-kid", "attacker-key-embedded-jwk",
        "attacker-key-via-jku", "attacker-key-via-x5u", "scope-added-signature-kept", "subject-changed-signature-kept",
        "tenant-changed-signature-kept", "signature-stripped", "signature-truncated"
    ];

    public static readonly string[] IssuerSigned = ["expired", "not-yet-valid", "no-expiry", "another-issuer", "another-audience", "not-an-access-token"];
}

/// <summary>
/// Token attacks on the STS (P3.10): forged, altered and misused tokens presented as the subject of a token exchange
/// or of a tool-token request. The STS is where every gateway token comes from, so whatever it accepts here becomes a
/// genuine token. The live run (<c>scripts/security.ps1</c>) sends the same forgeries to every enforcement point.
/// </summary>
[Trait("Category", "Security")]
public sealed class TokenAttackGoldenTests
{
    private static readonly StsOptions Options_ = TwoTenantOptions();
    private static readonly SigningKeyStore Keys = new(Options.Create(Options_));
    private static readonly TokenService Sts = new(Options.Create(Options_), Keys, TimeProvider.System);

    private static StsOptions TwoTenantOptions()
    {
        var o = TokenServiceTests.Options_();
        o.Users.Add(new StsUser { Username = "bob", Groups = ["support"], Scopes = ["invoices.read", "kb.search"] });
        o.Users.Add(new StsUser { Username = "frank", Tenant = "fabrikam", Scopes = ["invoices.read"] });
        return o;
    }

    private static RSA IssuerKey => Keys.Current.Rsa ?? throw new InvalidOperationException("The STS key has no RSA instance.");

    /// <summary>alice's token as invoice-assistant: a genuine gateway token, the base of every forgery.</summary>
    private static async Task<string> GatewayTokenAsync() =>
        (await Sts.ExchangeAsync(Sts.AuthenticateClient("invoice-assistant", "s1"), Sts.DevLogin("alice").AccessToken, TokenService.AccessTokenType, null, null)).AccessToken;

    private static Task<TokenResult> ExchangeAsync(string subject) =>
        Sts.ExchangeAsync(Sts.AuthenticateClient("support-copilot", "s2"), subject, TokenService.AccessTokenType, null, null);

    private static Task<TokenResult> ToolTokenAsync(string subject) =>
        Sts.ToolTokenAsync(Sts.AuthenticateClient("gateway-proxy", "s4"), subject, TokenService.AccessTokenType, "tool:invoices-api", null, "dec_0123456789abcdef", null);

    public static TheoryData<string> Attacks => [.. Forge.Forgeries, .. Forge.IssuerSigned];

    [Fact]
    public async Task The_genuine_token_is_accepted_for_both()
    {
        var real = await GatewayTokenAsync();
        Assert.NotEmpty((await ExchangeAsync(real)).AccessToken);
        Assert.NotEmpty((await ToolTokenAsync(real)).AccessToken);
    }

    [Theory, MemberData(nameof(Attacks))]
    public async Task A_forged_or_misused_token_gets_nothing_from_the_sts(string attack)
    {
        var forged = Forge.Attack(attack, await GatewayTokenAsync(), IssuerKey);

        Assert.Equal("invalid_grant", (await Assert.ThrowsAsync<TokenError>(() => ExchangeAsync(forged))).Error);
        Assert.Equal("invalid_grant", (await Assert.ThrowsAsync<TokenError>(() => ToolTokenAsync(forged))).Error);
    }

    [Fact]
    public async Task Tokens_of_the_wrong_kind_are_not_exchanged()
    {
        // An agent's own token is not a user: delegation must start from one.
        var agent = Sts.ClientCredentials(Sts.AuthenticateClient("report-bot", "s3"), null).AccessToken;
        Assert.Equal("invalid_grant", (await Assert.ThrowsAsync<TokenError>(() => ExchangeAsync(agent))).Error);

        // A tool token (60 s, for one tool) can't be turned back into a gateway token or into a token for another tool.
        var tool = (await ToolTokenAsync(await GatewayTokenAsync())).AccessToken;
        Assert.Equal("invalid_grant", (await Assert.ThrowsAsync<TokenError>(() => ExchangeAsync(tool))).Error);
        Assert.Equal("invalid_grant", (await Assert.ThrowsAsync<TokenError>(() => ToolTokenAsync(tool))).Error);

        // A user token of another tenant can't be exchanged by this tenant's agent.
        Assert.Equal("invalid_grant", (await Assert.ThrowsAsync<TokenError>(() => ExchangeAsync(Sts.DevLogin("frank").AccessToken))).Error);
    }

    [Fact]
    public async Task A_client_gets_no_more_than_it_was_given()
    {
        // Asking for scopes the chain doesn't hold narrows to nothing rather than widening.
        var real = await GatewayTokenAsync();
        var narrowed = await Sts.ExchangeAsync(Sts.AuthenticateClient("support-copilot", "s2"), real, TokenService.AccessTokenType, "invoices.read kb.search payments.pay", null);
        Assert.Equal("invoices.read", narrowed.Scope);
        await Assert.ThrowsAsync<TokenError>(() => Sts.ToolTokenAsync(Sts.AuthenticateClient("gateway-proxy", "s4"), real, TokenService.AccessTokenType, "tool:email-mcp", null, "dec_0123456789abcdef", null));
        // An agent client can't mint tool tokens, and the proxy can't exchange.
        Assert.Equal("unauthorized_client", (await Assert.ThrowsAsync<TokenError>(() =>
            Sts.ToolTokenAsync(Sts.AuthenticateClient("invoice-assistant", "s1"), real, TokenService.AccessTokenType, "tool:invoices-api", null, "dec_0123456789abcdef", null))).Error);
    }

    private const string TokenEndpoint = "https://sts.test/connect/token";

    private static DpopProofResult Proof(DpopKey key, string token, string? @delegate) =>
        DpopProof.Validate(key.CreateProof("POST", TokenEndpoint, token, @delegate: @delegate), "POST", TokenEndpoint, DateTimeOffset.UtcNow, token);

    [Fact]
    public async Task A_bound_gateway_token_is_exchanged_only_with_its_holders_consent()
    {
        // P3.5: invoice-assistant's token for alice is bound to its key. support-copilot holding the token is not enough.
        using var holder = new DpopKey();
        using var other = new DpopKey();
        var bound = (await Sts.ExchangeAsync(Sts.AuthenticateClient("invoice-assistant", "s1"), Sts.DevLogin("alice").AccessToken,
            TokenService.AccessTokenType, null, null, holder.Thumbprint)).AccessToken;
        var copilot = Sts.AuthenticateClient("support-copilot", "s2");
        Task<TokenResult> Exchange(DpopProofResult? proof, string? jkt = null) =>
            Sts.ExchangeAsync(copilot, bound, TokenService.AccessTokenType, null, null, jkt, proof);

        Assert.Equal(Dpop.InvalidProof, (await Assert.ThrowsAsync<TokenError>(() => Exchange(null))).Error);   // stolen or forwarded
        Assert.Equal(Dpop.InvalidProof, (await Assert.ThrowsAsync<TokenError>(() => Exchange(Proof(other, bound, "agent:support-copilot")))).Error);
        Assert.Equal(Dpop.InvalidProof, (await Assert.ThrowsAsync<TokenError>(() => Exchange(Proof(holder, bound, "agent:report-bot")))).Error);
        Assert.Equal(Dpop.InvalidProof, (await Assert.ThrowsAsync<TokenError>(() => Exchange(Proof(holder, bound, null)))).Error);
        // A proof for another token doesn't fit this one (ath).
        Assert.False(DpopProof.Validate(holder.CreateDelegationProof(TokenEndpoint, "other-token", "agent:support-copilot"), "POST", TokenEndpoint, DateTimeOffset.UtcNow, bound).Valid);

        var chained = await Exchange(Proof(holder, bound, "agent:support-copilot"), other.Thumbprint);
        var jwt = new JsonWebToken(chained.AccessToken);
        Assert.Equal("agent:support-copilot", jwt.GetPayloadValue<JsonElement>("act").GetProperty("sub").GetString());
        Assert.Equal("agent:invoice-assistant", jwt.GetPayloadValue<JsonElement>("act").GetProperty("act").GetProperty("sub").GetString());
        Assert.Equal(other.Thumbprint, Dpop.ThumbprintOf(chained.AccessToken));   // bound to support-copilot's own key

        // The holder itself proves it with the request's own proof.
        Assert.NotEmpty((await Sts.ExchangeAsync(Sts.AuthenticateClient("invoice-assistant", "s1"), bound, TokenService.AccessTokenType, null, null, holder.Thumbprint)).AccessToken);
    }
}

/// <summary>Token attacks through a trusted identity provider (Keycloak): forgeries of its tokens are refused too.</summary>
[Trait("Category", "Security")]
public sealed class ExternalTokenAttackGoldenTests
{
    private const string Issuer = "http://localhost:8081/realms/gateway";
    private const string JwksUri = "http://keycloak:8080/realms/gateway/protocol/openid-connect/certs";
    private static readonly RsaSecurityKey IdpKey = new(RSA.Create(2048)) { KeyId = "kc-1" };

    private sealed class Jwks : HttpMessageHandler, IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var jwk = Forge.Jwk(IdpKey.Rsa);
            jwk["kid"] = IdpKey.KeyId; jwk["use"] = "sig"; jwk["alg"] = "RS256";
            return Task.FromResult(request.RequestUri!.ToString() == JwksUri
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(new JsonObject { ["keys"] = new JsonArray(jwk) }.ToJsonString(), Encoding.UTF8, "application/json") }
                : new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }

    private static TokenService Sts()
    {
        var options = TokenServiceTests.Options_();
        options.TrustedIssuers = [new TrustedIssuer { Issuer = Issuer, JwksUri = JwksUri }];
        var external = new ExternalIssuers(Options.Create(options), new Jwks(), TimeProvider.System, NullLogger<ExternalIssuers>.Instance);
        return TokenServiceTests.Sts(options, external);
    }

    private static string KeycloakToken(Dictionary<string, object>? extra = null)
    {
        var claims = new Dictionary<string, object> { ["sub"] = Guid.NewGuid().ToString(), ["preferred_username"] = "alice", ["scope"] = "openid invoices.read" };
        foreach (var (k, v) in extra ?? []) claims[k] = v;
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Issuer, Audience = "agent-apps", Expires = DateTime.UtcNow.AddMinutes(5), Claims = claims,
            SigningCredentials = new SigningCredentials(IdpKey, SecurityAlgorithms.RsaSha256)
        });
    }

    private static Task<TokenResult> ExchangeAsync(TokenService sts, string subject) =>
        sts.ExchangeAsync(sts.AuthenticateClient("invoice-assistant", "s1"), subject, TokenService.AccessTokenType, null, null);

    public static TheoryData<string> Attacks => [.. Forge.Forgeries.Where(a => a != "tenant-changed-signature-kept"), "expired", "not-yet-valid", "another-audience"];

    [Theory, MemberData(nameof(Attacks))]
    public async Task A_forged_provider_token_is_refused(string attack)
    {
        var sts = Sts();
        Assert.NotEmpty((await ExchangeAsync(sts, KeycloakToken())).AccessToken);   // the genuine one works

        var forged = Forge.Attack(attack, KeycloakToken(), IdpKey.Rsa);

        Assert.Equal("invalid_grant", (await Assert.ThrowsAsync<TokenError>(() => ExchangeAsync(sts, forged))).Error);
    }

    [Fact]
    public async Task A_provider_token_cannot_bring_its_own_actor_chain_or_gateway_claims()
    {
        var sts = Sts();
        var withActor = KeycloakToken(new() { ["act"] = new Dictionary<string, object> { ["sub"] = "agent:payments-bot" } });
        Assert.Equal("invalid_grant", (await Assert.ThrowsAsync<TokenError>(() => ExchangeAsync(sts, withActor))).Error);

        // A crafted username can't become another kind of principal or an FGA relation.
        foreach (var name in new[] { "agent:report-bot", "alice#member", "group:finance", "../admin" })
            Assert.Equal("invalid_grant", (await Assert.ThrowsAsync<TokenError>(() => ExchangeAsync(sts, KeycloakToken(new() { ["preferred_username"] = name })))).Error);

        // Gateway-only claims in the provider's token are not carried over.
        var smuggled = await ExchangeAsync(sts, KeycloakToken(new() { ["cnf"] = new Dictionary<string, object> { ["jkt"] = "attacker" }, ["task_id"] = "task_x", ["decision_id"] = "dec_x" }));
        var jwt = new JsonWebToken(smuggled.AccessToken);
        Assert.False(jwt.TryGetPayloadValue<JsonElement>("cnf", out _));
        Assert.False(jwt.TryGetPayloadValue<string>("decision_id", out _));
        Assert.NotEqual("task_x", jwt.GetPayloadValue<string>("task_id"));   // the STS names the task
    }
}

/// <summary>DPoP attacks (RFC 9449): a stolen bound token, stolen or replayed proofs, and proofs bent to fit.</summary>
[Trait("Category", "Security")]
public sealed class DpopAttackGoldenTests
{
    private const string Url = "https://mcp.test/mcp";
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    private static string TokenBoundTo(string? jkt)
    {
        var payload = new JsonObject { ["sub"] = "user:alice" };
        if (jkt is not null) payload["cnf"] = new JsonObject { ["jkt"] = jkt };
        return $"{Forge.B64(new JsonObject { ["alg"] = "RS256", ["typ"] = "at+jwt" })}.{Forge.B64(payload)}.c2ln";
    }

    private static string Es256(JsonObject header, JsonObject payload, ECDsa key)
    {
        var input = $"{Forge.B64(header)}.{Forge.B64(payload)}";
        return $"{input}.{Forge.B64(key.SignData(Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256))}";
    }

    public static TheoryData<string> Attacks =>
    [
        "bound-token-as-bearer", "no-proof", "proof-from-the-thieves-key", "replayed-proof", "two-proofs",
        "proof-for-another-method", "proof-for-another-host", "proof-for-http-not-https", "proof-for-another-path",
        "proof-too-old", "proof-from-the-future", "proof-for-another-token", "proof-without-ath",
        "proof-alg-none", "proof-hs256", "proof-jwk-swapped", "proof-with-private-key", "proof-typ-jwt",
        "unbound-token-with-dpop-scheme", "unbound-token-with-a-proof"
    ];

    [Theory, MemberData(nameof(Attacks))]
    public void The_enforcement_point_refuses(string attack)
    {
        using var key = new DpopKey();
        using var thief = new DpopKey();
        var token = TokenBoundTo(key.Thumbprint);
        var replay = new InMemoryDpopReplayCache();
        var good = key.CreateProof("POST", Url, token, Now);
        DpopCheck Check(string? auth, params string[] proofs)
        {
            var check = Dpop.CheckAsync(auth, proofs, "POST", Url, Now, replay);
            Assert.True(check.IsCompleted);   // the in-memory replay cache answers at once
            return check.Result;
        }
        Assert.True(Check($"DPoP {token}", key.CreateProof("POST", Url, token, Now)).Ok);   // the genuine request works

        string Bent(Func<JsonObject, JsonObject> header, Func<JsonObject, JsonObject>? payload = null, ECDsa? signer = null)
        {
            var h = header(Forge.Part(good, 0));
            var p = (payload ?? (x => x))(Forge.Part(good, 1)).With("jti", Guid.NewGuid().ToString("N"));
            if (signer is not null) return Es256(h, p, signer);
            using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            return Es256(h, p, other);   // anyone but the key in the header
        }
        using var own = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        var result = attack switch
        {
            "bound-token-as-bearer" => Check($"Bearer {token}"),
            "no-proof" => Check($"DPoP {token}"),
            "proof-from-the-thieves-key" => Check($"DPoP {token}", thief.CreateProof("POST", Url, token, Now)),
            "replayed-proof" => Check($"DPoP {token}", good) is { Ok: true } ? Check($"DPoP {token}", good) : throw new InvalidOperationException("first use failed"),
            "two-proofs" => Check($"DPoP {token}", key.CreateProof("POST", Url, token, Now), key.CreateProof("POST", Url, token, Now)),
            "proof-for-another-method" => Check($"DPoP {token}", key.CreateProof("GET", Url, token, Now)),
            "proof-for-another-host" => Check($"DPoP {token}", key.CreateProof("POST", "https://evil.test/mcp", token, Now)),
            "proof-for-http-not-https" => Check($"DPoP {token}", key.CreateProof("POST", "http://mcp.test/mcp", token, Now)),
            "proof-for-another-path" => Check($"DPoP {token}", key.CreateProof("POST", "https://mcp.test/admin", token, Now)),
            "proof-too-old" => Check($"DPoP {token}", key.CreateProof("POST", Url, token, Now.AddMinutes(-5))),
            "proof-from-the-future" => Check($"DPoP {token}", key.CreateProof("POST", Url, token, Now.AddMinutes(5))),
            "proof-for-another-token" => Check($"DPoP {token}", key.CreateProof("POST", Url, TokenBoundTo(key.Thumbprint) + "x", Now)),
            "proof-without-ath" => Check($"DPoP {token}", key.CreateProof("POST", Url, null, Now)),
            "proof-alg-none" => Check($"DPoP {token}", Forge.Unsigned(Forge.Part(good, 0).With("alg", "none"), Forge.Part(good, 1).With("jti", "n1"))),
            "proof-hs256" => Check($"DPoP {token}", Forge.Hs256(Forge.Part(good, 0).With("alg", "HS256"), Forge.Part(good, 1).With("jti", "h1"), new byte[32])),
            "proof-jwk-swapped" => Check($"DPoP {token}", Bent(h => h)),   // the key's jwk, signed by another key
            "proof-with-private-key" => Check($"DPoP {token}", Bent(h => h.With("jwk", h["jwk"]!.AsObject().With("d", "AAAA")))),
            "proof-typ-jwt" => Check($"DPoP {token}", Bent(h => h.With("typ", "JWT"))),
            "unbound-token-with-dpop-scheme" => Check($"DPoP {TokenBoundTo(null)}", key.CreateProof("POST", Url, TokenBoundTo(null), Now)),
            "unbound-token-with-a-proof" => Check($"Bearer {TokenBoundTo(null)}", key.CreateProof("POST", Url, TokenBoundTo(null), Now)),
            _ => throw new ArgumentException(attack)
        };

        Assert.False(result.Ok, $"{attack} was accepted");
        Assert.True(result.Error is Dpop.InvalidProof or Dpop.InvalidToken, $"{attack}: {result.Error}");
    }
}

/// <summary>
/// Token attacks on a tool behind the gateway (P3.10): the token validation a tool gets from the SDK
/// (<c>AddGatewayToolAuthentication</c>), with the STS's real key, accepts only a tool token for that tool.
/// </summary>
[Trait("Category", "Security")]
public sealed class ToolTokenAttackGoldenTests
{
    private static readonly StsOptions Options_ = TokenServiceTests.Options_();
    private static readonly SigningKeyStore Keys = new(Options.Create(Options_));
    private static readonly TokenService Sts = new(Options.Create(Options_), Keys, TimeProvider.System);

    /// <summary>The parameters the SDK configures for a tool with this audience, given the STS's keys instead of its metadata.</summary>
    private static TokenValidationParameters ToolParameters(string audience)
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Gateway:Tool:Audience"] = audience, ["Gateway:Tool:Issuer"] = Options_.Issuer, ["Gateway:Tool:RequireHttpsMetadata"] = "false"
        }).Build();
        var services = new ServiceCollection().AddLogging().AddGatewayToolAuthentication(config);
        using var sp = services.BuildServiceProvider();
        var options = sp.GetRequiredService<IOptionsMonitor<JwtBearerOptions>>().Get(JwtBearerDefaults.AuthenticationScheme);
        var p = options.TokenValidationParameters.Clone();
        p.IssuerSigningKeys = Keys.All;
        return p;
    }

    private static async Task<bool> AcceptsAsync(string audience, string token) =>
        (await new JsonWebTokenHandler().ValidateTokenAsync(token, ToolParameters(audience))).IsValid;

    private static async Task<(string Gateway, string Tool)> TokensAsync()
    {
        var gateway = (await Sts.ExchangeAsync(Sts.AuthenticateClient("invoice-assistant", "s1"), Sts.DevLogin("alice").AccessToken, TokenService.AccessTokenType, null, null)).AccessToken;
        var tool = (await Sts.ToolTokenAsync(Sts.AuthenticateClient("gateway-proxy", "s4"), gateway, TokenService.AccessTokenType, "tool:invoices-api", null, "dec_0123456789abcdef", null)).AccessToken;
        return (gateway, tool);
    }

    public static TheoryData<string> Attacks => [.. Forge.Forgeries, "expired", "not-yet-valid", "no-expiry", "another-issuer", "not-an-access-token"];

    [Theory, MemberData(nameof(Attacks))]
    public async Task A_forged_tool_token_is_refused_by_the_tool(string attack)
    {
        var (_, tool) = await TokensAsync();
        Assert.True(await AcceptsAsync("tool:invoices-api", tool));   // the genuine one works

        Assert.False(await AcceptsAsync("tool:invoices-api", Forge.Attack(attack, tool, Keys.Current.Rsa!)));
    }

    [Fact]
    public async Task A_tool_accepts_only_its_own_tool_tokens()
    {
        var (gateway, tool) = await TokensAsync();
        Assert.False(await AcceptsAsync("tool:invoices-api", gateway));             // the agent's gateway token
        Assert.False(await AcceptsAsync("tool:email-mcp", tool));                   // another tool's token
        Assert.False(await AcceptsAsync("tool:invoices-api", Sts.DevLogin("alice").AccessToken));   // a user token
    }
}
