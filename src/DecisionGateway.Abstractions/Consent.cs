using System.Text.Json.Serialization;

namespace DecisionGateway.Abstractions;

/// <summary>How long a user's consent lasts.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<ConsentKind>))]
public enum ConsentKind
{
    /// <summary>Until the user revokes it.</summary>
    Standing,
    /// <summary>Until a set time.</summary>
    TimeBound,
    /// <summary>Only for one task (agent run), and at most until a set time.</summary>
    Task
}

/// <summary>
/// One user's consent for one agent to use one tool for them (P2.6). Stored in OpenFGA as
/// <c>user:alice delegator delegation:invoice-assistant/payments.pay</c> with the <c>consent_valid</c> condition.
/// </summary>
public sealed record ConsentRecord(
    string User,
    string Agent,
    string Tool,
    ConsentKind Kind,
    DateTimeOffset GrantedAt,
    DateTimeOffset? ExpiresAt,
    string? Task,
    bool Active)
{
    /// <summary>Standing consents are stored with this end, so every consent has one.</summary>
    public static readonly DateTimeOffset StandingEnd = new(9999, 12, 31, 0, 0, 0, TimeSpan.Zero);
}

/// <summary>What a call needs the user to allow: this agent, this tool, optionally only for this task.</summary>
public sealed record ConsentNeeded(string User, string Agent, string Tool, string? Task, string? Url);

/// <summary>
/// Tokens to refuse after a user revokes an agent (P2.6): every gateway token for that user and agent issued before
/// the revocation. Kept until those tokens would have expired anyway.
/// </summary>
public interface ITokenRevocations
{
    /// <summary>One tenant's revocations (P3.9). Without it, the default tenant's.</summary>
    ITokenRevocations ForTenant(string tenant) => this;

    /// <summary>Refuse tokens for <paramref name="user"/> and <paramref name="agent"/> issued before <paramref name="before"/>.</summary>
    ValueTask RevokeAsync(string user, string agent, DateTimeOffset before, CancellationToken ct = default);

    /// <summary>When tokens for this user and agent were last revoked, if they still could be in use.</summary>
    ValueTask<DateTimeOffset?> RevokedBeforeAsync(string user, string agent, CancellationToken ct = default);
}

/// <summary>Reads, grants and revokes consents (the Consent Center's store).</summary>
public interface IConsentStore
{
    /// <summary>One tenant's consents (P3.9: they live in the tenant's OpenFGA store). Without it, the default tenant's.</summary>
    IConsentStore ForTenant(string tenant) => this;

    Task<IReadOnlyList<ConsentRecord>> ListAsync(string? user, string? agent, DateTimeOffset now, CancellationToken ct = default);
    Task GrantAsync(IReadOnlyList<ConsentRecord> consents, CancellationToken ct = default);
    /// <summary>Revokes the user's consent for the agent: for one tool, or for every tool when <paramref name="tool"/> is null. Returns the tools revoked.</summary>
    Task<IReadOnlyList<string>> RevokeAsync(string user, string agent, string? tool, CancellationToken ct = default);
}

/// <summary>Where users give consent: the Consent Center in the admin portal (P2.6).</summary>
public sealed class ConsentOptions
{
    public const string Section = "Gateway:Consent";

    /// <summary>The portal's base URL; RequireConsent answers link to its Consent Center. No link when unset.</summary>
    public string? PortalUrl { get; set; }

    /// <summary>How long revoked tokens are remembered: at least the gateway token lifetime.</summary>
    public int RevokedTokenSeconds { get; set; } = 900;

    /// <summary>The longest a task-bound consent lasts.</summary>
    public int MaxTaskConsentHours { get; set; } = 24;
}
