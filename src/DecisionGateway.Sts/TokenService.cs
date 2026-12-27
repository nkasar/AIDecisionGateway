using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using System.Text;
using DecisionGateway.Abstractions;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace DecisionGateway.Sts;

/// <param name="Bound">The token is DPoP-bound (<c>cnf.jkt</c>): token_type DPoP.</param>
public sealed record TokenResult(string AccessToken, int ExpiresIn, string Scope, bool Bound = false);

public sealed class TokenError(string error, string description) : Exception(description)
{
    public string Error { get; } = error;
}

/// <summary>
/// Gateway STS:
/// <list type="bullet">
/// <item>client credentials for autonomous agents;</item>
/// <item>RFC 8693 token exchange for agents acting for a user, where the user token comes from a trusted
/// identity provider (Keycloak, Entra ID) or, in development, this STS; adds the nested <c>act</c> claim;</item>
/// <item>RFC 8693 exchange with an <c>audience</c> parameter for enforcement points: a gateway token becomes a
/// 60-second token for one downstream tool, bound to the decision that allowed the call.</item>
/// </list>
/// Production can replace this with Duende IdentityServer or the enterprise IdP's token exchange.
/// </summary>
public sealed partial class TokenService
{
    public const string TokenExchangeGrant = "urn:ietf:params:oauth:grant-type:token-exchange";
    public const string AccessTokenType = "urn:ietf:params:oauth:token-type:access_token";
    public const string JwtTokenType = "urn:ietf:params:oauth:token-type:jwt";

    private readonly StsOptions _options;
    private readonly SigningKeyStore _keys;
    private readonly ExternalIssuers? _external;
    private readonly JsonWebTokenHandler _handler = new();
    private readonly TimeProvider _clock;
    private readonly IRegistry? _registry;
    private readonly IRegistryChangeFeed? _feed;
    private readonly Counter<long>? _refusals;
    private readonly IDpopReplayCache _used;

    /// <summary>The audience prefix of a token the A2A proxy gets for the agent asked (P3.5): <c>a2a:support-copilot</c>.</summary>
    public const string A2aAudiencePrefix = "a2a:";

    public TokenService(IOptions<StsOptions> options, SigningKeyStore keys, TimeProvider clock, ExternalIssuers? external = null,
                        IRegistry? registry = null, IRegistryChangeFeed? feed = null, IMeterFactory? meters = null, IDpopReplayCache? used = null)
    {
        _used = used ?? new InMemoryDpopReplayCache(clock);
        _options = options.Value;
        _keys = keys;
        _clock = clock;
        _external = external;
        _registry = registry;
        _feed = feed;
        _refusals = meters?.Create("DecisionGateway.Sts").CreateCounter<long>("gateway.sts.refusals", description: "Token requests refused because the agent is not registered or not approved");
    }

    /// <summary>
    /// The agent a client acts as, or null for clients that are not agents (enforcement points, services, admins):
    /// a subject <c>agent:x</c>, or no subject on a client that is not an enforcement point.
    /// </summary>
    public static string? AgentIdOf(StsClient client) => client.Subject switch
    {
        null => client.GrantTypes.Contains("tool-token") ? null : client.ClientId,
        var s when s.StartsWith("agent:", StringComparison.Ordinal) => s["agent:".Length..],
        _ => null
    };

    /// <summary>
    /// "No token for unregistered or unapproved agents": with a registry configured, an agent client gets a token
    /// only while the registry lists it as Approved. Suspending or retiring it stops new tokens within one poll.
    /// An agent whose tokens must be DPoP-bound (P2.8) gets one only with a DPoP proof (<paramref name="dpopThumbprint"/>).
    /// </summary>
    public async Task CheckAgentAsync(StsClient client, string? dpopThumbprint = null, CancellationToken ct = default)
    {
        if (AgentIdOf(client) is not { } agentId) return;
        if (_registry is null)
        {
            if (client.RequireDpop && dpopThumbprint is null) throw DpopRequired(agentId);
            return;
        }
        RequireRegistry(client);
        var agent = await _registry.ForTenant(TenantOf(client)).GetAgentAsync(agentId, ct);   // P3.9: in the client's tenant
        if (agent is { Status: LifecycleStatus.Approved })
        {
            if (dpopThumbprint is null && Dpop.RequiredFor(agent))
            {
                _refusals?.Add(1, new KeyValuePair<string, object?>("agent", agentId), new KeyValuePair<string, object?>("reason", "dpop_required"));
                throw DpopRequired(agentId);
            }
            return;
        }
        var reason = agent is null ? "not_registered" : agent.Status.ToString();
        _refusals?.Add(1, new KeyValuePair<string, object?>("agent", agentId), new KeyValuePair<string, object?>("reason", reason));
        throw new TokenError("unauthorized_client", agent is null
            ? $"Agent '{agentId}' is not registered in the agent registry."
            : $"Agent '{agentId}' is {agent.Status} in the agent registry.");
    }

    /// <summary>An STS that just started and hasn't read the registry yet can't answer for agents.</summary>
    public void RequireRegistry(StsClient client)
    {
        if (AgentIdOf(client) is not null && _registry is not null && _feed is { IsLoaded: false })
            throw new TokenError("temporarily_unavailable", "The agent registry is not available yet; try again shortly.");
    }

    private static TokenError DpopRequired(string agentId) => new(Dpop.InvalidProof,
        $"Agent '{agentId}' must prove possession of a key: send a DPoP proof (RFC 9449) with the token request.");

    /// <summary>The tenant a client's tokens carry (P3.9).</summary>
    public string TenantOf(StsClient client) => string.IsNullOrWhiteSpace(client.Tenant) ? _options.Tenant : client.Tenant;

    /// <summary>A token this STS issues to itself for a service audience (e.g. reading the registry).</summary>
    public TokenResult SelfToken(string audience, string scope) => Issue(new Dictionary<string, object>
    {
        ["sub"] = "service:sts", ["client_id"] = "sts", ["scope"] = scope, ["tid"] = _options.Tenant
    }, audience, scope, Lifetime);

    public object Jwks() => _keys.Jwks();

    public StsClient AuthenticateClient(string? clientId, string? clientSecret)
    {
        var client = _options.Clients.FirstOrDefault(c => c.ClientId == clientId);
        if (client is null || clientSecret is null ||
            !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(client.ClientSecret), Encoding.UTF8.GetBytes(clientSecret)))
            throw new TokenError("invalid_client", "Client authentication failed.");
        return client;
    }

    /// <summary>Dev-only stand-in for OIDC sign-in: a user token an agent app can exchange. <paramref name="mfa"/> pretends a second factor was used.</summary>
    public TokenResult DevLogin(string username, bool mfa = false)
    {
        var user = _options.Users.FirstOrDefault(u => u.Username == username)
                   ?? throw new TokenError("invalid_request", $"Unknown user '{username}'.");
        var scope = string.Join(' ', user.Scopes);
        return Issue(new Dictionary<string, object>
        {
            ["sub"] = $"user:{user.Username}",
            ["scope"] = scope,
            ["groups"] = user.Groups.ToArray(),
            ["tid"] = string.IsNullOrWhiteSpace(user.Tenant) ? _options.Tenant : user.Tenant,
            ["acr"] = mfa ? AuthStrength.Mfa : AuthStrength.Password,
            ["auth_time"] = _clock.GetUtcNow().ToUnixTimeSeconds()
        }, _options.UserTokenAudience, scope, Lifetime);
    }

    public const string DiscoveryScope = "mcp.discover";

    public TokenResult ClientCredentials(StsClient client, string? requestedScope, string? audience = null, string? dpopThumbprint = null)
    {
        if (!client.GrantTypes.Contains("client_credentials"))
            throw new TokenError("unauthorized_client", "Client may not use client_credentials.");
        if (!string.IsNullOrWhiteSpace(audience) && client.ServiceAudiences.Contains(audience)
            && _options.ServiceAudiences.TryGetValue(audience, out var serviceScopes))
        {
            // A gateway service calling another (e.g. reading the registry): its own identity, that audience's scopes only.
            var granted = Narrow(requestedScope, serviceScopes);
            return Issue(new Dictionary<string, object>
            {
                ["sub"] = client.Subject ?? $"service:{client.ClientId}",
                ["client_id"] = client.ClientId,
                ["scope"] = granted,
                ["tid"] = TenantOf(client)
            }, audience, granted, Lifetime);
        }
        if (!string.IsNullOrWhiteSpace(audience))
        {
            // An enforcement point reading a tool server's catalogue (e.g. MCP tools/list). The token carries
            // no user, agent or decision, so tool servers must refuse it for anything but discovery.
            if (!client.GrantTypes.Contains("tool-token") || !client.AllowedAudiences.Contains(audience))
                throw new TokenError("invalid_target", "Client may not request tokens for this audience.");
            if (!client.Scopes.Contains(DiscoveryScope))
                throw new TokenError("invalid_scope", $"Client lacks the {DiscoveryScope} scope.");
            return Issue(new Dictionary<string, object>
            {
                ["sub"] = client.Subject ?? $"pep:{client.ClientId}",
                ["client_id"] = client.ClientId,
                ["scope"] = DiscoveryScope,
                ["tid"] = TenantOf(client)
            }, audience, DiscoveryScope, TimeSpan.FromSeconds(_options.ToolTokenLifetimeSeconds));
        }
        var scope = Narrow(requestedScope, client.Scopes);
        var claims = new Dictionary<string, object>
        {
            ["sub"] = client.Subject ?? $"agent:{client.ClientId}",
            ["client_id"] = client.ClientId,
            ["scope"] = scope,
            ["tid"] = TenantOf(client)
        };
        return Issue(Bind(claims, dpopThumbprint), _options.GatewayAudience, scope, Lifetime);
    }

    /// <summary>
    /// RFC 8693 with no <c>audience</c>: the calling agent (actor) exchanges a user's token (subject) for a
    /// gateway token. Granted scope = requested ∩ agent's scopes ∩ subject token's scopes. If the subject
    /// token already has an actor (agent-to-agent), the chain is nested and can only narrow.
    /// <para>P3.5: a DPoP-bound subject token is exchanged only by whoever holds its key: the request's own proof is made
    /// with that key, or <paramref name="subjectProof"/> is, naming this agent as the one it delegates to. A stolen
    /// or forwarded token is useless without the key, as at every enforcement point.</para>
    /// </summary>
    public async Task<TokenResult> ExchangeAsync(StsClient actor, string? subjectToken, string? subjectTokenType, string? requestedScope, string? taskId,
                                                 string? dpopThumbprint = null, DpopProofResult? subjectProof = null)
    {
        if (!actor.GrantTypes.Contains("token-exchange"))
            throw new TokenError("unauthorized_client", "Client may not use token exchange.");
        var actorSub = $"agent:{AgentIdOf(actor) ?? actor.ClientId}";
        // P3.5: a token the A2A proxy got for this agent, after the decision service allowed the delegation.
        var subject = IsA2aToken(subjectToken, actorSub) ? await ValidateA2aAsync(subjectToken!, subjectTokenType, actorSub)
            : await ValidateSubjectAsync(subjectToken, subjectTokenType);
        if (subject.Jkt is { } held && held != dpopThumbprint)
        {
            if (subjectProof is null)
                throw new TokenError(Dpop.InvalidProof, $"The subject token is DPoP-bound: send {Dpop.SubjectProofParameter}, a DPoP proof for this request made with its key and naming the agent it delegates to.");
            if (subjectProof.Thumbprint != held)
                throw new TokenError(Dpop.InvalidProof, $"{Dpop.SubjectProofParameter} was not made with the subject token's key.");
            if (subjectProof.Delegate != actorSub)
                throw new TokenError(Dpop.InvalidProof, $"{Dpop.SubjectProofParameter} lets {subjectProof.Delegate ?? "no agent"} exchange the token, not {actorSub}.");
        }
        // P3.9: an agent acts only for users of its own tenant; the tenant comes from the tokens, never the request.
        if (subject.Tenant != TenantOf(actor))
            throw new TokenError("invalid_grant", "The user and the agent belong to different tenants.");

        var scope = Narrow(requestedScope, actor.Scopes.Intersect(subject.Scopes).ToList());
        // The agent's name, which tenants may share; the client id is unique across tenants.
        var act = new Dictionary<string, object> { ["sub"] = actorSub };
        if (subject.A2a) act = subject.Act!.Value.Deserialize<Dictionary<string, object>>()!;   // already [this agent, ...]
        else if (subject.Act is { } previousAct)
        {
            // P3.10: no longer than the decision service reads; it refuses a longer chain.
            if (DepthOf(previousAct) >= GatewayPrincipal.MaxActors)
                throw new TokenError("invalid_grant", $"The delegation chain already has {GatewayPrincipal.MaxActors} agents.");
            act["act"] = previousAct; // nested chain, current actor outermost
        }

        var claims = new Dictionary<string, object>
        {
            ["sub"] = subject.Sub,
            ["act"] = act,
            ["client_id"] = actor.ClientId,
            ["scope"] = scope,
            ["tid"] = subject.Tenant,
            ["task_id"] = string.IsNullOrWhiteSpace(taskId) ? "task_" + Guid.CreateVersion7().ToString("N")[..12] : taskId
        };
        if (subject.Groups.Count > 0) claims["groups"] = subject.Groups.ToArray();
        if (subject.A2a && subject.TaskId is { } a2aTask) claims["task_id"] = a2aTask;   // the caller's task goes on
        // How and when the user signed in travels with every delegated token, so the PDP can ask for step-up (RFC 9470).
        if (subject.Acr is not null) claims["acr"] = subject.Acr;
        if (subject.AuthTime is { } at) claims["auth_time"] = at;
        return Issue(Bind(claims, dpopThumbprint), _options.GatewayAudience, scope, Lifetime);
    }

    /// <summary>
    /// RFC 8693 with <c>audience</c>: an enforcement point (proxy) that holds a gateway token and a Permit
    /// for one call exchanges it for a short-lived token only that tool accepts. Tools never see the
    /// gateway token, so a token stolen from one tool cannot be replayed at another or at the gateway.
    /// </summary>
    public async Task<TokenResult> ToolTokenAsync(StsClient pep, string? subjectToken, string? subjectTokenType, string? audience,
                                                  string? requestedScope, string? decisionId, int? ttlSeconds)
    {
        if (!pep.GrantTypes.Contains("tool-token"))
            throw new TokenError("unauthorized_client", "Client may not mint tool tokens.");
        if (string.IsNullOrWhiteSpace(audience) || !pep.AllowedAudiences.Contains(audience))
            throw new TokenError("invalid_target", "Client may not mint tokens for this audience.");
        if (string.IsNullOrWhiteSpace(decisionId) || !DecisionIdPattern().IsMatch(decisionId))
            throw new TokenError("invalid_request", "decision_id is required.");
        if (subjectTokenType != AccessTokenType || string.IsNullOrEmpty(subjectToken))
            throw new TokenError("invalid_request", "subject_token of type access_token is required.");

        // Only gateway tokens from this STS: user tokens from the IdP must first go through the gateway.
        var validation = await _handler.ValidateTokenAsync(subjectToken, OwnParameters([_options.GatewayAudience]));
        if (!validation.IsValid) throw new TokenError("invalid_grant", "subject_token is invalid or expired.");
        var gw = (JsonWebToken)validation.SecurityToken;

        var subjectScopes = ScopesOf(gw);
        var scope = string.IsNullOrWhiteSpace(requestedScope) ? string.Join(' ', subjectScopes) : Narrow(requestedScope, subjectScopes);
        if (scope.Length == 0) throw new TokenError("invalid_scope", "The subject token carries no scope.");

        var claims = new Dictionary<string, object>
        {
            ["sub"] = gw.Subject,
            ["client_id"] = pep.ClientId,
            ["scope"] = scope,
            ["decision_id"] = decisionId,
            ["tid"] = gw.TryGetPayloadValue<string>("tid", out var tid) ? tid : _options.Tenant
        };
        if (gw.TryGetPayloadValue<JsonElement>("act", out var act)) claims["act"] = act;
        if (gw.TryGetPayloadValue<string>("task_id", out var task)) claims["task_id"] = task;
        if (gw.TryGetPayloadValue<string>("acr", out var acr)) claims["acr"] = acr;
        if (gw.TryGetPayloadValue<long>("auth_time", out var authTime)) claims["auth_time"] = authTime;

        var max = _options.ToolTokenLifetimeSeconds;
        var ttl = TimeSpan.FromSeconds(Math.Clamp(ttlSeconds ?? max, 5, max));
        return Issue(claims, audience, scope, ttl);
    }

    /// <summary>A validated user token: Acr is the gateway's sign-in level (pwd or mfa), AuthTime when, in Unix seconds.</summary>
    /// <param name="Jkt">The key a token from this STS is bound to (<c>cnf.jkt</c>), if any.</param>
    /// <param name="A2a">An A2A token (P3.5): its <paramref name="Act"/> already names the exchanging agent first.</param>
    private sealed record Subject(string Sub, IReadOnlyList<string> Scopes, IReadOnlyList<string> Groups, string Tenant, JsonElement? Act,
                                  string? Acr = null, long? AuthTime = null, string? Jkt = null, bool A2a = false, string? TaskId = null);

    /// <summary>
    /// RFC 8693 with an <c>a2a:</c> audience (P3.5): the A2A proxy, holding the calling agent's gateway token and the decision
    /// that lets it ask <c>agent</c>, gets a short-lived token only that agent can exchange, once, with
    /// <c>act = [agent, ...the caller's chain]</c>. The asked agent never sees the caller's token.
    /// </summary>
    public async Task<TokenResult> A2aTokenAsync(StsClient pep, string? subjectToken, string? subjectTokenType, string? audience, string? decisionId)
    {
        if (!pep.GrantTypes.Contains("a2a-token"))
            throw new TokenError("unauthorized_client", "Client may not mint A2A tokens.");
        if (audience is null || !audience.StartsWith(A2aAudiencePrefix, StringComparison.Ordinal) || !AgentIdPattern().IsMatch(audience[A2aAudiencePrefix.Length..]))
            throw new TokenError("invalid_target", $"audience must be {A2aAudiencePrefix}<agent id>.");
        if (string.IsNullOrWhiteSpace(decisionId) || !DecisionIdPattern().IsMatch(decisionId))
            throw new TokenError("invalid_request", "decision_id is required.");
        if (subjectTokenType != AccessTokenType || string.IsNullOrEmpty(subjectToken))
            throw new TokenError("invalid_request", "subject_token of type access_token is required.");

        var validation = await _handler.ValidateTokenAsync(subjectToken, OwnParameters([_options.GatewayAudience]));
        if (!validation.IsValid) throw new TokenError("invalid_grant", "subject_token is invalid or expired.");
        var gw = (JsonWebToken)validation.SecurityToken;

        var asked = new Dictionary<string, object> { ["sub"] = $"agent:{audience[A2aAudiencePrefix.Length..]}" };
        if (gw.TryGetPayloadValue<JsonElement>("act", out var act))
        {
            if (DepthOf(act) >= GatewayPrincipal.MaxActors)
                throw new TokenError("invalid_grant", $"The delegation chain already has {GatewayPrincipal.MaxActors} agents.");
            asked["act"] = act;
        }
        else if (!gw.Subject.StartsWith("agent:", StringComparison.Ordinal))
            throw new TokenError("invalid_grant", "The subject token names no agent.");
        // An autonomous caller (sub agent:a, no act) stays the subject: the chain reads [asked agent, agent:a].

        var scope = string.Join(' ', ScopesOf(gw));
        var claims = new Dictionary<string, object>
        {
            ["sub"] = gw.Subject,
            ["act"] = asked,
            ["client_id"] = pep.ClientId,
            ["scope"] = scope,
            ["decision_id"] = decisionId,
            ["tid"] = gw.TryGetPayloadValue<string>("tid", out var tid) ? tid : _options.Tenant
        };
        if (gw.TryGetPayloadValue<string>("task_id", out var task)) claims["task_id"] = task;
        if (gw.TryGetPayloadValue<JsonElement>("groups", out var groups)) claims["groups"] = groups;
        if (gw.TryGetPayloadValue<string>("acr", out var acr)) claims["acr"] = acr;
        if (gw.TryGetPayloadValue<long>("auth_time", out var authTime)) claims["auth_time"] = authTime;
        return Issue(claims, audience, scope, TimeSpan.FromSeconds(_options.ToolTokenLifetimeSeconds));
    }

    private bool IsA2aToken(string? token, string actorSub)
    {
        if (string.IsNullOrEmpty(token)) return false;
        try { return _handler.ReadJsonWebToken(token).Audiences.Contains(A2aAudiencePrefix + actorSub["agent:".Length..]); }
        catch (ArgumentException) { return false; }
    }

    /// <summary>An A2A token for <paramref name="actorSub"/>: genuine, for it, naming it first in the chain, and used once.</summary>
    private async Task<Subject> ValidateA2aAsync(string token, string? tokenType, string actorSub)
    {
        if (tokenType is not (AccessTokenType or JwtTokenType))
            throw new TokenError("invalid_request", "subject_token of type access_token is required.");
        var result = await _handler.ValidateTokenAsync(token, OwnParameters([A2aAudiencePrefix + actorSub["agent:".Length..]]));
        if (!result.IsValid) throw new TokenError("invalid_grant", "subject_token is invalid or expired.");
        var jwt = (JsonWebToken)result.SecurityToken;
        if (!jwt.TryGetPayloadValue<JsonElement>("act", out var act) || act.ValueKind != JsonValueKind.Object
            || !act.TryGetProperty("sub", out var first) || first.GetString() != actorSub)
            throw new TokenError("invalid_grant", "The A2A token was not made for this agent.");
        if (!jwt.TryGetPayloadValue<string>("jti", out var jti) || !await _used.TryUseAsync("a2a:" + jti, new DateTimeOffset(jwt.ValidTo, TimeSpan.Zero) + TimeSpan.FromSeconds(30)))
            throw new TokenError("invalid_grant", "This A2A token was already exchanged.");
        return new Subject(jwt.Subject, ScopesOf(jwt), StringsOf(jwt, "groups"),
            jwt.TryGetPayloadValue<string>("tid", out var t) ? t : _options.Tenant, act,
            jwt.TryGetPayloadValue<string>("acr", out var acr) && acr is AuthStrength.Mfa or AuthStrength.Password ? acr : null,
            jwt.TryGetPayloadValue<long>("auth_time", out var at) ? at : null,
            A2a: true, TaskId: jwt.TryGetPayloadValue<string>("task_id", out var task) ? task : null);
    }

    private async Task<Subject> ValidateSubjectAsync(string? token, string? tokenType)
    {
        if (tokenType is not (AccessTokenType or JwtTokenType) || string.IsNullOrEmpty(token))
            throw new TokenError("invalid_request", "subject_token of type access_token is required.");

        string issuer;
        try { issuer = _handler.ReadJsonWebToken(token).Issuer; }
        catch (ArgumentException) { throw new TokenError("invalid_grant", "subject_token is not a JWT."); }

        if (issuer == _options.Issuer)
        {
            var own = await _handler.ValidateTokenAsync(token, OwnParameters([_options.UserTokenAudience, _options.GatewayAudience]));
            if (!own.IsValid) throw new TokenError("invalid_grant", "subject_token is invalid or expired.");
            var jwt = (JsonWebToken)own.SecurityToken;
            if (!jwt.Subject.StartsWith("user:", StringComparison.Ordinal))
                throw new TokenError("invalid_grant", "Delegation must start from a user.");
            return new Subject(jwt.Subject, ScopesOf(jwt), StringsOf(jwt, "groups"),
                jwt.TryGetPayloadValue<string>("tid", out var t) ? t : _options.Tenant,
                jwt.TryGetPayloadValue<JsonElement>("act", out var a) ? a : null,
                jwt.TryGetPayloadValue<string>("acr", out var acr) && acr is AuthStrength.Mfa or AuthStrength.Password ? acr : null,
                jwt.TryGetPayloadValue<long>("auth_time", out var at) ? at : null, Dpop.ThumbprintOf(token));
        }

        var trusted = _external?.Find(issuer) ?? throw new TokenError("invalid_grant", "subject_token issuer is not trusted.");
        var keys = await _external.GetKeysAsync(trusted, _handler.ReadJsonWebToken(token).Kid);
        var result = await _handler.ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = trusted.Issuer,
            ValidAudience = trusted.Audience,
            IssuerSigningKeys = keys,
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
            ClockSkew = TimeSpan.FromSeconds(30)
        });
        if (!result.IsValid) throw new TokenError("invalid_grant", "subject_token is invalid or expired.");
        var ext = (JsonWebToken)result.SecurityToken;
        if (ext.TryGetPayloadValue<JsonElement>("act", out _))
            throw new TokenError("invalid_grant", "External tokens may not carry an actor chain.");

        var username = ext.TryGetPayloadValue<string>(trusted.UsernameClaim, out var u) ? u : null;
        if (string.IsNullOrWhiteSpace(username) || !UsernamePattern().IsMatch(username))
            throw new TokenError("invalid_grant", $"subject_token has no usable '{trusted.UsernameClaim}' claim.");
        // The provider's acr, or a second factor among its amr methods (Keycloak's password grant reports acr "pwd"
        // with amr ["pwd","otp"]), maps to the gateway's mfa. No auth_time claim: the token's issue time stands in.
        var acrLevel = AuthStrength.FromIdp(ext.TryGetPayloadValue<string>("acr", out var idpAcr) ? idpAcr : null,
            AmrOf(ext), trusted.MfaAcrValues, trusted.MfaMethods);
        var authTime = ext.TryGetPayloadValue<long>("auth_time", out var extAuth) ? extAuth : new DateTimeOffset(ext.IssuedAt, TimeSpan.Zero).ToUnixTimeSeconds();
        var tenant = ext.TryGetPayloadValue<string>(trusted.TenantClaim, out var tid) && !string.IsNullOrWhiteSpace(tid) ? tid
            : trusted.Tenant ?? _options.Tenant;
        if (!TenantPattern().IsMatch(tenant))
            throw new TokenError("invalid_grant", $"subject_token has an unusable '{trusted.TenantClaim}' claim.");
        return new Subject($"user:{username}", ScopesOf(ext), StringsOf(ext, trusted.GroupsClaim),
            tenant, null, acrLevel, authTime);   // a provider's cnf is its own business, not carried over
    }

    private TokenValidationParameters OwnParameters(IEnumerable<string> audiences) => new()
    {
        ValidIssuer = _options.Issuer,
        ValidAudiences = audiences,
        IssuerSigningKeys = _keys.All,
        ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
        ValidTypes = ["at+jwt"],   // only access tokens, as every enforcement point requires (RFC 9068; P3.10)
        ClockSkew = TimeSpan.FromSeconds(30)
    };

    private TimeSpan Lifetime => TimeSpan.FromMinutes(_options.TokenLifetimeMinutes);

    private static int DepthOf(JsonElement act)
    {
        var depth = 0;
        for (var node = act; node.ValueKind == JsonValueKind.Object; depth++)
            if (!node.TryGetProperty("act", out node)) return depth + 1;
        return depth;
    }

    private static List<string> ScopesOf(JsonWebToken jwt) =>
        jwt.TryGetPayloadValue<string>("scope", out var s) ? s.Split(' ', StringSplitOptions.RemoveEmptyEntries).ToList() : [];

    private static List<string> StringsOf(JsonWebToken jwt, string claim)
    {
        if (!jwt.TryGetPayloadValue<JsonElement>(claim, out var e)) return [];
        var values = e.ValueKind switch
        {
            JsonValueKind.Array => e.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!),
            JsonValueKind.String => [e.GetString()!],
            _ => []
        };
        return values.Select(v => v.TrimStart('/')).Where(v => UsernamePattern().IsMatch(v)).Distinct().ToList();
    }

    private static List<string> AmrOf(JsonWebToken jwt)
    {
        if (!jwt.TryGetPayloadValue<JsonElement>("amr", out var e)) return [];
        return e.ValueKind switch
        {
            JsonValueKind.Array => e.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!).ToList(),
            JsonValueKind.String => [e.GetString()!],
            _ => []
        };
    }

    private static string Narrow(string? requested, IReadOnlyCollection<string> allowed)
    {
        var granted = string.IsNullOrWhiteSpace(requested)
            ? allowed
            : requested.Split(' ', StringSplitOptions.RemoveEmptyEntries).Where(allowed.Contains).ToList();
        if (granted.Count == 0) throw new TokenError("invalid_scope", "None of the requested scopes can be granted.");
        return string.Join(' ', granted.Distinct());
    }

    /// <summary>Binds a gateway token to the agent's DPoP key (RFC 9449 <c>cnf.jkt</c>) when it sent a proof.</summary>
    private static Dictionary<string, object> Bind(Dictionary<string, object> claims, string? dpopThumbprint)
    {
        if (dpopThumbprint is not null) claims["cnf"] = new Dictionary<string, object> { ["jkt"] = dpopThumbprint };
        return claims;
    }

    private TokenResult Issue(Dictionary<string, object> claims, string audience, string scope, TimeSpan lifetime)
    {
        var now = _clock.GetUtcNow().UtcDateTime;
        claims["jti"] = Guid.NewGuid().ToString("N");
        var token = _handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = _options.Issuer,
            Audience = audience,
            IssuedAt = now,
            NotBefore = now,
            Expires = now + lifetime,
            Claims = claims,
            SigningCredentials = new SigningCredentials(_keys.Current, SecurityAlgorithms.RsaSha256),
            TokenType = "at+jwt"
        });
        return new TokenResult(token, (int)lifetime.TotalSeconds, scope, claims.ContainsKey("cnf"));
    }

    // Identifiers become FGA object ids (user:<name>, group:<name>): no spaces, '#', ':' or '/'.
    [GeneratedRegex(@"^[A-Za-z0-9._@\-]{1,128}$")]
    private static partial Regex UsernamePattern();

    /// <summary>As the registry checks a tenant (P3.9).</summary>
    [GeneratedRegex(@"^[a-z0-9][a-z0-9-]{1,62}$")]
    private static partial Regex TenantPattern();

    [GeneratedRegex(@"^[A-Za-z0-9_\-]{1,64}$")]
    private static partial Regex DecisionIdPattern();

    [GeneratedRegex("^[a-z][a-z0-9-]{1,62}$")]
    private static partial Regex AgentIdPattern();
}
