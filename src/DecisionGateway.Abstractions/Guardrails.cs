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

    /// <summary>
    /// Checks on the tool's result (P3.4). The decision turns them into output obligations; the enforcement point sends
    /// the result to the decision service's output check before the agent sees it. <see cref="GuardrailUse.Arguments"/>
    /// names top-level properties of the result.
    /// </summary>
    public GuardrailUse[] Output { get; init; } = [];

    /// <summary>The largest result the agent may get, in bytes, when the tool has output checks (default 1 MiB).</summary>
    public int? OutputMaxBytes { get; init; }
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

    /// <summary>Prompt injection in text (an offline classifier, ADR 0009). Flags, never blocks.</summary>
    public const string Injection = "injection";

    /// <summary>Personal data in text (Presidio, ADR 0010); settings choose entities and when to block.</summary>
    public const string Pii = "pii";

    /// <summary>Recipient and URL arguments against shared domain lists (settings: <c>lists</c>, <c>onViolation</c>).</summary>
    public const string Egress = "egress";

    /// <summary>The providers the gateway ships and where each can run. The registry refuses manifests that name any other.</summary>
    public static readonly IReadOnlyDictionary<string, GuardrailPhase> Known = new Dictionary<string, GuardrailPhase>(StringComparer.Ordinal)
    {
        [Schema] = GuardrailPhase.Both,
        [Secrets] = GuardrailPhase.Both,
        [Injection] = GuardrailPhase.Both,
        [Pii] = GuardrailPhase.Both,
        [Egress] = GuardrailPhase.Input
    };

    /// <summary>Default time a provider gets per call (doc 07 §8).</summary>
    public const int DefaultTimeoutMs = 150;

    /// <summary>Default time an output check gets: results are longer than arguments.</summary>
    public const int DefaultOutputTimeoutMs = 1000;

    /// <summary>Bounds for <see cref="GuardrailUse.TimeoutMs"/>.</summary>
    public const int MinTimeoutMs = 10, MaxTimeoutMs = 5000;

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
/// <param name="Content">The arguments the provider should check (<see cref="GuardrailUse.Arguments"/>, or all).</param>
/// <param name="Arguments">All the call's arguments, for context, e.g. the recipient when the PII check looks at the body.</param>
public sealed record GuardrailInput(
    string Tool,
    int RiskTier,
    GuardrailPhase Phase,
    IReadOnlyDictionary<string, JsonElement> Content,
    GuardrailUse Use,
    IReadOnlyDictionary<string, JsonElement>? Arguments = null,
    string? Tenant = null)
{
    public IReadOnlyDictionary<string, JsonElement> AllArguments => Arguments ?? Content;

    /// <summary>Whose registry the guardrail reads (domain lists, P3.9): the tool's tenant.</summary>
    public string TenantOrDefault => Tenant ?? Tenancy.Default;

    /// <summary>A setting from <see cref="GuardrailUse.Settings"/>, or undefined.</summary>
    public JsonElement Setting(string name) =>
        Use.Settings is { ValueKind: JsonValueKind.Object } s && s.TryGetProperty(name, out var v) ? v : default;

    /// <summary>A string-array setting; empty when unset.</summary>
    public string[] Strings(string name) => Setting(name) is { ValueKind: JsonValueKind.Array } a
        ? [.. a.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!)]
        : [];

    /// <summary>Every string in <see cref="Content"/>, nested ones included, with its JSON pointer.</summary>
    public IEnumerable<(string Location, string Text)> Texts()
    {
        foreach (var (name, value) in Content)
            foreach (var t in Walk(value, "/" + name.Replace("~", "~0").Replace("/", "~1"))) yield return t;

        static IEnumerable<(string, string)> Walk(JsonElement e, string at)
        {
            switch (e.ValueKind)
            {
                case JsonValueKind.String: yield return (at, e.GetString()!); break;
                case JsonValueKind.Object:
                    foreach (var p in e.EnumerateObject())
                        foreach (var t in Walk(p.Value, at + "/" + p.Name.Replace("~", "~0").Replace("/", "~1"))) yield return t;
                    break;
                case JsonValueKind.Array:
                    var i = 0;
                    foreach (var item in e.EnumerateArray())
                        foreach (var t in Walk(item, $"{at}/{i++}")) yield return t;
                    break;
            }
        }
    }
}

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

/// <summary>
/// A provider with a first-use cost (a connection to open, a model to load) that it can pay at start-up, so the
/// first calls after a deployment don't run out of their time budget.
/// </summary>
public interface IGuardrailWarmup
{
    Task WarmUpAsync(CancellationToken ct);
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
