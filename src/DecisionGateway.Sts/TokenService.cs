using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace DecisionGateway.Sts;

public sealed record TokenResult(string AccessToken, int ExpiresIn, string Scope);

public sealed class TokenError(string error, string description) : Exception(description)
{
    public string Error { get; } = error;
}

/// <summary>
/// Minimal Gateway STS for the walking skeleton: client credentials for autonomous agents and
/// RFC 8693 token exchange for agents acting on behalf of a user (adds the <c>act</c> claim).
/// Production replaces this with Duende IdentityServer or the enterprise IdP.
/// </summary>
public sealed class TokenService
{
    public const string TokenExchangeGrant = "urn:ietf:params:oauth:grant-type:token-exchange";
    public const string AccessTokenType = "urn:ietf:params:oauth:token-type:access_token";

    private readonly StsOptions _options;
    private readonly RsaSecurityKey _key;
    private readonly SigningCredentials _credentials;
    private readonly JsonWebTokenHandler _handler = new();
    private readonly TimeProvider _clock;

    public TokenService(IOptions<StsOptions> options, TimeProvider clock)
    {
        _options = options.Value;
        _clock = clock;
        // Ephemeral key: tokens die with the process. Persist in Key Vault / HSM beyond Phase 0.
        _key = new RsaSecurityKey(RSA.Create(2048)) { KeyId = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8)) };
        _credentials = new SigningCredentials(_key, SecurityAlgorithms.RsaSha256);
    }

    public object Jwks()
    {
        var p = _key.Rsa.ExportParameters(false);
        return new
        {
            keys = new[]
            {
                new { kty = "RSA", use = "sig", alg = "RS256", kid = _key.KeyId,
                      n = Base64UrlEncoder.Encode(p.Modulus), e = Base64UrlEncoder.Encode(p.Exponent) }
            }
        };
    }

    public StsClient AuthenticateClient(string? clientId, string? clientSecret)
    {
        var client = _options.Clients.FirstOrDefault(c => c.ClientId == clientId);
        if (client is null || clientSecret is null ||
            !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(client.ClientSecret), Encoding.UTF8.GetBytes(clientSecret)))
            throw new TokenError("invalid_client", "Client authentication failed.");
        return client;
    }

    /// <summary>Dev-only stand-in for OIDC sign-in: a user token an agent app can exchange.</summary>
    public TokenResult DevLogin(string username)
    {
        var user = _options.Users.FirstOrDefault(u => u.Username == username)
                   ?? throw new TokenError("invalid_request", $"Unknown user '{username}'.");
        var scope = string.Join(' ', user.Scopes);
        return Issue(new Dictionary<string, object>
        {
            ["sub"] = $"user:{user.Username}",
            ["scope"] = scope,
            ["tid"] = _options.Tenant
        }, _options.UserTokenAudience, scope);
    }

    public TokenResult ClientCredentials(StsClient client, string? requestedScope)
    {
        if (!client.GrantTypes.Contains("client_credentials"))
            throw new TokenError("unauthorized_client", "Client may not use client_credentials.");
        var scope = Narrow(requestedScope, client.Scopes);
        return Issue(new Dictionary<string, object>
        {
            ["sub"] = client.Subject ?? $"agent:{client.ClientId}",
            ["client_id"] = client.ClientId,
            ["scope"] = scope,
            ["tid"] = _options.Tenant
        }, _options.GatewayAudience, scope);
    }

    /// <summary>
    /// RFC 8693: the calling agent (actor) exchanges a user's token (subject) for a gateway token.
    /// Granted scope = requested ∩ agent's scopes ∩ subject token's scopes. If the subject token
    /// already has an actor (agent-to-agent), the chain is nested and can only narrow.
    /// </summary>
    public async Task<TokenResult> ExchangeAsync(StsClient actor, string? subjectToken, string? subjectTokenType, string? requestedScope, string? taskId)
    {
        if (!actor.GrantTypes.Contains("token-exchange"))
            throw new TokenError("unauthorized_client", "Client may not use token exchange.");
        if (subjectTokenType != AccessTokenType || string.IsNullOrEmpty(subjectToken))
            throw new TokenError("invalid_request", "subject_token of type access_token is required.");

        var validation = await _handler.ValidateTokenAsync(subjectToken, new TokenValidationParameters
        {
            ValidIssuer = _options.Issuer,
            ValidAudiences = [_options.UserTokenAudience, _options.GatewayAudience],
            IssuerSigningKey = _key,
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
            ClockSkew = TimeSpan.FromSeconds(30)
        });
        if (!validation.IsValid) throw new TokenError("invalid_grant", "subject_token is invalid or expired.");

        var subject = (JsonWebToken)validation.SecurityToken;
        var sub = subject.Subject;
        if (!sub.StartsWith("user:", StringComparison.Ordinal))
            throw new TokenError("invalid_grant", "Delegation must start from a user.");

        var subjectScopes = subject.TryGetPayloadValue<string>("scope", out var s) ? s.Split(' ', StringSplitOptions.RemoveEmptyEntries) : [];
        var scope = Narrow(requestedScope, actor.Scopes.Intersect(subjectScopes).ToList());

        var act = new Dictionary<string, object> { ["sub"] = $"agent:{actor.ClientId}" };
        if (subject.TryGetPayloadValue<JsonElement>("act", out var previousAct))
            act["act"] = previousAct; // nested chain, current actor outermost

        var claims = new Dictionary<string, object>
        {
            ["sub"] = sub,
            ["act"] = act,
            ["client_id"] = actor.ClientId,
            ["scope"] = scope,
            ["tid"] = subject.TryGetPayloadValue<string>("tid", out var tid) ? tid : _options.Tenant,
            ["task_id"] = string.IsNullOrWhiteSpace(taskId) ? "task_" + Guid.CreateVersion7().ToString("N")[..12] : taskId
        };
        return Issue(claims, _options.GatewayAudience, scope);
    }

    private static string Narrow(string? requested, IReadOnlyCollection<string> allowed)
    {
        var granted = string.IsNullOrWhiteSpace(requested)
            ? allowed
            : requested.Split(' ', StringSplitOptions.RemoveEmptyEntries).Where(allowed.Contains).ToList();
        if (granted.Count == 0) throw new TokenError("invalid_scope", "None of the requested scopes can be granted.");
        return string.Join(' ', granted.Distinct());
    }

    private TokenResult Issue(Dictionary<string, object> claims, string audience, string scope)
    {
        var now = _clock.GetUtcNow().UtcDateTime;
        var lifetime = TimeSpan.FromMinutes(_options.TokenLifetimeMinutes);
        claims["jti"] = Guid.NewGuid().ToString("N");
        var token = _handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = _options.Issuer,
            Audience = audience,
            IssuedAt = now,
            NotBefore = now,
            Expires = now + lifetime,
            Claims = claims,
            SigningCredentials = _credentials,
            TokenType = "at+jwt"
        });
        return new TokenResult(token, (int)lifetime.TotalSeconds, scope);
    }
}
