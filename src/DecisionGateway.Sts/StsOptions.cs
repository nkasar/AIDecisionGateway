namespace DecisionGateway.Sts;

public sealed class StsOptions
{
    public const string Section = "Sts";

    /// <summary>Stable issuer string, independent of the host name the STS is reached on.</summary>
    public string Issuer { get; set; } = "https://sts.decision-gateway.local";

    /// <summary>Audience of delegated / agent tokens: the decision gateway.</summary>
    public string GatewayAudience { get; set; } = "decision-gateway";

    /// <summary>Audience of user sign-in tokens handed to agent apps (the subject_token in token exchange).</summary>
    public string UserTokenAudience { get; set; } = "agent-apps";

    public int TokenLifetimeMinutes { get; set; } = 10;
    public string Tenant { get; set; } = "contoso";

    /// <summary>Stand-in for OIDC sign-in in the walking skeleton. Never enable outside local development.</summary>
    public bool EnableDevLogin { get; set; }

    public List<StsUser> Users { get; set; } = [];
    public List<StsClient> Clients { get; set; } = [];
}

public sealed class StsUser
{
    public required string Username { get; set; }
    public List<string> Scopes { get; set; } = [];
}

public sealed class StsClient
{
    public required string ClientId { get; set; }
    public required string ClientSecret { get; set; }

    /// <summary><c>client_credentials</c> and/or <c>token-exchange</c>.</summary>
    public List<string> GrantTypes { get; set; } = [];
    public List<string> Scopes { get; set; } = [];

    /// <summary>FGA-style subject for client-credentials tokens, e.g. <c>agent:report-bot</c>.</summary>
    public string? Subject { get; set; }
}
