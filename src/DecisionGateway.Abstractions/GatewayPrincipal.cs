namespace DecisionGateway.Abstractions;

/// <summary>
/// The verified identity behind a request, built from the access token.
/// Subject and actor ids are FGA-style object ids: <c>user:alice</c>, <c>agent:report-bot</c>.
/// </summary>
/// <param name="Subject">Token <c>sub</c>: the user (delegated) or the agent (autonomous).</param>
/// <param name="Actors">The <c>act</c> chain, current actor first (RFC 8693). Empty for autonomous agents.</param>
public sealed record GatewayPrincipal(
    string Subject,
    IReadOnlyList<string> Actors,
    string TenantId,
    IReadOnlySet<string> Scopes,
    string? TaskId = null)
{
    public bool IsDelegated => Subject.StartsWith("user:", StringComparison.Ordinal) && Actors.Count > 0;

    /// <summary>The agent that is calling right now.</summary>
    public string? PrimaryAgent =>
        Actors.Count > 0 ? Actors[0]
        : Subject.StartsWith("agent:", StringComparison.Ordinal) ? Subject
        : null;

    public static string IdOf(string objectId) =>
        objectId[(objectId.IndexOf(':') + 1)..];
}
