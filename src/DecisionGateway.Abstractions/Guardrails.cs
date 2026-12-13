using System.Text.Json;
using System.Text.Json.Serialization;

namespace DecisionGateway.Abstractions;

/// <summary>What a content check concluded about a call (doc 07 §1).</summary>
[JsonConverter(typeof(JsonStringEnumConverter<GuardrailVerdict>))]
public enum GuardrailVerdict { Pass, Flag, Block }

/// <summary>Whether a provider checks arguments (before the tool runs), results (after it), or both.</summary>
[Flags]
[JsonConverter(typeof(JsonStringEnumConverter<GuardrailPhase>))]
public enum GuardrailPhase { Input = 1, Output = 2, Both = Input | Output }

/// <summary>
/// Enforce: a Block denies the call and a Flag becomes a fact for policy. Shadow: the provider runs and its verdict is
/// recorded and counted ("would block"), but it changes nothing, so a new check can be watched before it is enforced.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<GuardrailMode>))]
public enum GuardrailMode { Enforce, Shadow }

/// <summary>The content checks a tool asks for (P3.1), in its manifest under <c>guardrails</c>.</summary>
public sealed record ToolGuardrails
{
    /// <summary>Checks on the arguments, run by the decision service before the tool is called.</summary>
    public GuardrailUse[] Input { get; init; } = [];

    /// <summary>Checks on the tool's result, run by the enforcement points (P3.4; accepted and reviewed now, not yet run).</summary>
    public GuardrailUse[] Output { get; init; } = [];
}

/// <summary>One provider on one tool.</summary>
public sealed record GuardrailUse
{
    /// <summary>A provider name from <see cref="GuardrailProviders.Known"/>, e.g. <c>schema</c> or <c>secrets</c>.</summary>
    public required string Provider { get; init; }

    public GuardrailMode Mode { get; init; } = GuardrailMode.Enforce;

    /// <summary>Top-level arguments to check; empty means all of them.</summary>
    public string[] Arguments { get; init; } = [];

    /// <summary>Provider settings, e.g. <c>{ "schema": { ... } }</c> for the schema provider.</summary>
    public JsonElement? Settings { get; init; }

    /// <summary>Per-call time budget in milliseconds; unset: the gateway default (150 ms).</summary>
    public int? TimeoutMs { get; init; }
}

public static class GuardrailProviders
{
    /// <summary>JSON Schema validation of the arguments (settings: <c>{ "schema": { ... } }</c>).</summary>
    public const string Schema = "schema";

    /// <summary>Keys, tokens and private keys in text arguments (gitleaks-style rules plus an entropy check).</summary>
    public const string Secrets = "secrets";

    /// <summary>The providers the gateway ships and where each can run. The registry refuses manifests that name any other.</summary>
    public static readonly IReadOnlyDictionary<string, GuardrailPhase> Known = new Dictionary<string, GuardrailPhase>(StringComparer.Ordinal)
    {
        [Schema] = GuardrailPhase.Input,
        [Secrets] = GuardrailPhase.Both
    };

    /// <summary>Default time a provider gets per call (doc 07 §8).</summary>
    public const int DefaultTimeoutMs = 150;

    /// <summary>Bounds for <see cref="GuardrailUse.TimeoutMs"/>.</summary>
    public const int MinTimeoutMs = 10, MaxTimeoutMs = 2000;

    /// <summary>
    /// Why this manifest's guardrails are not valid, or empty. Checks provider names and phases, timeouts and argument
    /// names; provider-specific settings (such as the schema) are checked by the registry with the provider's own code.
    /// </summary>
    public static IEnumerable<string> Problems(ToolGuardrails g)
    {
        foreach (var (phase, uses) in new[] { (GuardrailPhase.Input, g.Input), (GuardrailPhase.Output, g.Output) })
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var u in uses)
            {
                if (!Known.TryGetValue(u.Provider ?? "", out var phases)) { yield return $"unknown guardrail provider '{u.Provider}'"; continue; }
                if (!phases.HasFlag(phase)) yield return $"guardrail '{u.Provider}' cannot check {phase.ToString().ToLowerInvariant()}";
                if (!seen.Add(u.Provider!)) yield return $"guardrail '{u.Provider}' listed twice for {phase.ToString().ToLowerInvariant()}";
                if (u.TimeoutMs is { } t && (t < MinTimeoutMs || t > MaxTimeoutMs)) yield return $"guardrail '{u.Provider}' timeout must be {MinTimeoutMs}-{MaxTimeoutMs} ms";
                if (u.Arguments.Any(string.IsNullOrWhiteSpace)) yield return $"guardrail '{u.Provider}' has an empty argument name";
            }
        }
    }
}

/// <summary>What a provider is given: the call, the tool's tier and the arguments it should look at.</summary>
public sealed record GuardrailInput(
    string Tool,
    int RiskTier,
    GuardrailPhase Phase,
    IReadOnlyDictionary<string, JsonElement> Content,
    GuardrailUse Use);

/// <summary>
/// One thing a provider found. <see cref="Location"/> is a JSON pointer into the arguments (<c>/body</c>) and the span is
/// a character range in that string. Findings never carry the matched text itself: they are written to the audit.
/// </summary>
public sealed record GuardrailFinding(string Kind, string Location, int? Start = null, int? End = null, string? Detail = null);

public sealed record GuardrailResult(
    GuardrailVerdict Verdict,
    double Score,
    IReadOnlyList<GuardrailFinding> Findings,
    IReadOnlyList<Obligation> SuggestedObligations)
{
    public static readonly GuardrailResult Pass = new(GuardrailVerdict.Pass, 0, [], []);
}

/// <summary>A content check (doc 07 §1). Implementations must be thread-safe: one instance serves every call.</summary>
public interface IGuardrailProvider
{
    string Name { get; }

    /// <summary>Recorded with every verdict, so the audit says which rules decided (doc 07 §8).</summary>
    string Version { get; }

    GuardrailPhase Phases { get; }

    ValueTask<GuardrailResult> EvaluateAsync(GuardrailInput input, CancellationToken ct);
}

/// <summary>One provider's verdict on one call, as recorded in the audit and used by policy.</summary>
public sealed record GuardrailTrace
{
    public required string Provider { get; init; }
    public string? Version { get; init; }
    public required GuardrailPhase Phase { get; init; }
    public required GuardrailMode Mode { get; init; }

    /// <summary>Null when the provider couldn't answer (see <see cref="Error"/>).</summary>
    public GuardrailVerdict? Verdict { get; init; }

    public double Score { get; init; }
    public IReadOnlyList<GuardrailFinding> Findings { get; init; } = [];
    public double DurationMs { get; init; }

    /// <summary>Why there is no verdict: <c>timeout</c>, <c>unavailable</c> (unknown provider) or <c>error</c>.</summary>
    public string? Error { get; init; }
}
