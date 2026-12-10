using System.Text.Json.Serialization;

namespace DecisionGateway.Abstractions;

/// <summary>
/// When a delegated call needs a recent strong sign-in by the user (step-up, RFC 9470). Part of the tool manifest
/// (<c>stepUp</c>). Left out, it comes from <see cref="DefaultsFor"/>: tier-3 tools need MFA within 10 minutes.
/// </summary>
public sealed record StepUpPolicy
{
    /// <summary>False turns step-up off for this tool, whatever its tier.</summary>
    public bool Required { get; init; } = true;

    /// <summary>The sign-in strength needed: <c>mfa</c> (the only level above <c>pwd</c> for now).</summary>
    public string Acr { get; init; } = AuthStrength.Mfa;

    /// <summary>How long ago the strong sign-in may be, in seconds.</summary>
    public int MaxAgeSeconds { get; init; } = 600;

    public static readonly StepUpPolicy Off = new() { Required = false };

    public static StepUpPolicy DefaultsFor(int riskTier) => riskTier >= 3 ? new StepUpPolicy() : Off;

    /// <summary>The manifest's policy, or the tier default when the manifest has none.</summary>
    public static StepUpPolicy Effective(ToolDescriptor tool) => tool.StepUp ?? DefaultsFor(tool.RiskTier);
}

/// <summary>What the user must do before the call can run: sign in again with <see cref="AcrValues"/>, no older than <see cref="MaxAge"/> seconds.</summary>
public sealed record StepUpChallenge(
    [property: JsonPropertyName("acr_values")] string AcrValues,
    [property: JsonPropertyName("max_age")] int MaxAge);

/// <summary>
/// Sign-in strength levels the gateway understands, weakest first: <c>pwd</c> (one factor) and <c>mfa</c>.
/// The STS maps what the identity provider says (its <c>acr</c>, or MFA methods in <c>amr</c>) onto these.
/// </summary>
public static class AuthStrength
{
    public const string Password = "pwd";
    public const string Mfa = "mfa";

    /// <summary><c>amr</c> values (RFC 8176) that mean a second factor was used.</summary>
    public static readonly string[] DefaultMfaMethods = ["mfa", "otp", "hwk", "swk", "sms", "fpt", "face", "iris", "retina", "vbm"];

    public static int Rank(string? acr) => acr switch { Mfa => 2, Password => 1, _ => 0 };

    public static bool Satisfies(string? have, string need) => Rank(have) >= Math.Max(1, Rank(need));

    /// <summary>The gateway's level for an identity provider's <c>acr</c> and <c>amr</c>.</summary>
    public static string FromIdp(string? acr, IEnumerable<string> amr, IEnumerable<string>? mfaAcrValues = null, IEnumerable<string>? mfaMethods = null)
    {
        if (acr is not null && (mfaAcrValues ?? [Mfa]).Contains(acr, StringComparer.Ordinal)) return Mfa;
        return amr.Intersect(mfaMethods ?? DefaultMfaMethods, StringComparer.Ordinal).Any() ? Mfa : Password;
    }

    /// <summary>
    /// Whether a sign-in of strength <paramref name="acr"/> at <paramref name="authTime"/> meets <paramref name="policy"/> at
    /// <paramref name="now"/>. An unknown sign-in time never counts as recent.
    /// </summary>
    public static bool Meets(string? acr, DateTimeOffset? authTime, StepUpPolicy policy, DateTimeOffset now) =>
        Satisfies(acr, policy.Acr) && authTime is { } t && now - t <= TimeSpan.FromSeconds(policy.MaxAgeSeconds) && t <= now.AddMinutes(1);
}
