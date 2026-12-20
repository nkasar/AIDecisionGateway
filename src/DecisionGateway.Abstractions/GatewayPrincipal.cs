namespace DecisionGateway.Abstractions;

/// <summary>
/// The verified identity behind a request, built from the access token.
/// Subject and actor ids are FGA-style object ids: <c>user:alice</c>, <c>agent:report-bot</c>.
/// </summary>
/// <param name="Subject">Token <c>sub</c>: the user (delegated) or the agent (autonomous).</param>
/// <param name="Actors">The <c>act</c> chain, current actor first (RFC 8693). Empty for autonomous agents.</param>
/// <param name="Groups">The user's groups from the identity provider (token <c>groups</c> claim), e.g. <c>finance</c>.</param>
/// <param name="Acr">How strongly the user signed in (<c>pwd</c> or <c>mfa</c>), as the STS mapped it. Null when unknown.</param>
/// <param name="AuthTime">When the user signed in (token <c>auth_time</c>). Null when unknown.</param>
public sealed record GatewayPrincipal(
    string Subject,
    IReadOnlyList<string> Actors,
    string TenantId,
    IReadOnlySet<string> Scopes,
    string? TaskId = null,
    IReadOnlyList<string>? Groups = null,
    string? Acr = null,
    DateTimeOffset? AuthTime = null,
    DateTimeOffset? IssuedAt = null,
    string? DpopThumbprint = null)
{
    /// <summary>Most groups taken from one token; OpenFGA limits contextual tuples per check.</summary>
    public const int MaxGroups = 20;

    /// <summary>Longest agent chain accepted (<c>act</c>). A longer one is refused, never cut short: every agent in it counts.</summary>
    public const int MaxActors = 10;

    public bool IsDelegated => Subject.StartsWith("user:", StringComparison.Ordinal) && Actors.Count > 0;

    /// <summary>The agent that is calling right now.</summary>
    public string? PrimaryAgent =>
        Actors.Count > 0 ? Actors[0]
        : Subject.StartsWith("agent:", StringComparison.Ordinal) ? Subject
        : null;

    /// <summary>
    /// Every agent that has a part in the call: the one calling now first, then those it acts for (also one acting on its
    /// own, as the subject). A call gets no more than the weakest of them could have (P3.10). Empty for a plain user.
    /// </summary>
    public IReadOnlyList<string> Chain => Subject.StartsWith("agent:", StringComparison.Ordinal) && !Actors.Contains(Subject, StringComparer.Ordinal)
        ? [.. Actors, Subject] : Actors;

    public static string IdOf(string objectId) =>
        objectId[(objectId.IndexOf(':') + 1)..];
}
