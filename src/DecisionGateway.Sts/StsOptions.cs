namespace DecisionGateway.Sts;

public sealed class StsOptions
{
    public const string Section = "Sts";

    /// <summary>Stable issuer string, independent of the host name the STS is reached on.</summary>
    public string Issuer { get; set; } = "https://sts.decision-gateway.local";

    /// <summary>Audience of delegated / agent tokens: the decision gateway.</summary>
    public string GatewayAudience { get; set; } = "decision-gateway";

    /// <summary>Audience of user tokens this STS issues itself (dev login only).</summary>
    public string UserTokenAudience { get; set; } = "agent-apps";

    public int TokenLifetimeMinutes { get; set; } = 10;

    /// <summary>Upper bound for downstream tool tokens.</summary>
    public int ToolTokenLifetimeSeconds { get; set; } = 60;

    /// <summary>
    /// The tenant of users, agents and services that name none of their own (P3.9). A token always carries a tenant
    /// (<c>tid</c>); it is never taken from a request.
    /// </summary>
    public string Tenant { get; set; } = "contoso";

    /// <summary>
    /// Folder holding RSA signing keys as PEM files. Keys survive restarts and the JWKS publishes the
    /// current and previous keys. Empty = an ephemeral in-memory key (tests).
    /// </summary>
    public string? KeysPath { get; set; }

    /// <summary>Create a new signing key when the newest one is older than this.</summary>
    public int KeyRotationDays { get; set; } = 30;

    /// <summary>How often the keys folder is read again, for keys another replica made or an operator deleted.</summary>
    public int KeyRefreshSeconds { get; set; } = 30;

    /// <summary>A new key is published this long before it signs. Longer than <see cref="KeyRefreshSeconds"/>, so every replica has it by then.</summary>
    public int KeyActivationMinutes { get; set; } = 10;

    /// <summary>Stand-in for OIDC sign-in, for unit tests and offline runs only. Never enable outside local development.</summary>
    public bool EnableDevLogin { get; set; }

    /// <summary>Identity providers whose user tokens may be exchanged (e.g. Keycloak, Entra ID).</summary>
    public List<TrustedIssuer> TrustedIssuers { get; set; } = [];

    /// <summary>
    /// Audiences of internal gateway services and the scopes a token for each may carry, e.g.
    /// <c>registry</c> to <c>[registry.read]</c>. Clients list the ones they may ask for in <see cref="StsClient.ServiceAudiences"/>.
    /// </summary>
    public Dictionary<string, List<string>> ServiceAudiences { get; set; } = new()
    {
        ["registry"] = ["registry.read"],
        ["approvals"] = ["approvals.write", "approvals.read"],
        // The decision audit feed (SIEM export, P3.6). Agents get this audience too, but never this scope.
        ["decision-gateway"] = ["audit.export"]
    };

    public List<StsUser> Users { get; set; } = [];
    public List<StsClient> Clients { get; set; } = [];
}

/// <summary>An external OIDC provider whose access tokens can be the subject_token of a token exchange.</summary>
public sealed class TrustedIssuer
{
    public required string Issuer { get; set; }

    /// <summary>Where to fetch signing keys. May differ from the issuer host (e.g. inside a container network).</summary>
    public required string JwksUri { get; set; }

    /// <summary>Required audience of the user token.</summary>
    public string Audience { get; set; } = "agent-apps";

    public string UsernameClaim { get; set; } = "preferred_username";
    public string GroupsClaim { get; set; } = "groups";

    /// <summary>
    /// The user's tenant (P3.9): the provider's <see cref="TenantClaim"/> when the token has one (a Keycloak user
    /// attribute), else this issuer's <see cref="Tenant"/>, else the STS's.
    /// </summary>
    public string? Tenant { get; set; }

    public string TenantClaim { get; set; } = "tid";

    /// <summary>Provider <c>acr</c> values that mean MFA (mapped to the gateway's <c>mfa</c>).</summary>
    public List<string> MfaAcrValues { get; set; } = ["mfa"];

    /// <summary>Provider <c>amr</c> methods that mean a second factor (RFC 8176), e.g. Keycloak's <c>otp</c>.</summary>
    public List<string> MfaMethods { get; set; } = [.. DecisionGateway.Abstractions.AuthStrength.DefaultMfaMethods];
}

public sealed class StsUser
{
    public required string Username { get; set; }
    public List<string> Scopes { get; set; } = [];
    public List<string> Groups { get; set; } = [];

    /// <summary>The user's tenant; <see cref="StsOptions.Tenant"/> when not set.</summary>
    public string? Tenant { get; set; }
}

public sealed class StsClient
{
    public required string ClientId { get; set; }
    public required string ClientSecret { get; set; }

    /// <summary><c>client_credentials</c>, <c>token-exchange</c> and/or <c>tool-token</c> (enforcement points only).</summary>
    public List<string> GrantTypes { get; set; } = [];
    public List<string> Scopes { get; set; } = [];

    /// <summary>FGA-style subject for client-credentials tokens, e.g. <c>agent:report-bot</c>.</summary>
    public string? Subject { get; set; }

    /// <summary>Internal service audiences this client may get client-credentials tokens for (see <see cref="StsOptions.ServiceAudiences"/>).</summary>
    public List<string> ServiceAudiences { get; set; } = [];

    /// <summary>For <c>tool-token</c> clients: tool audiences this enforcement point may mint tokens for.</summary>
    public List<string> AllowedAudiences { get; set; } = [];

    /// <summary>
    /// Whether this client's agent tokens must be DPoP-bound when no agent registry is configured. With a registry, the
    /// agent's <c>requireDpop</c> (default: risk tier 2 and up) decides.
    /// </summary>
    public bool RequireDpop { get; set; }

    /// <summary>
    /// The tenant this client belongs to (P3.9); <see cref="StsOptions.Tenant"/> when not set. Agents in different
    /// tenants may share a name (<see cref="Subject"/>), never a client id. An agent acts only for users of its tenant.
    /// </summary>
    public string? Tenant { get; set; }
}
