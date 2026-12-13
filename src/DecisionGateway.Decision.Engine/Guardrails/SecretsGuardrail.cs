using System.Text.Json;
using System.Text.RegularExpressions;
using DecisionGateway.Abstractions;

namespace DecisionGateway.Decision.Engine.Guardrails;

/// <summary>
/// Keys, tokens and private keys in text arguments (P3.1), the way gitleaks finds them: rules for well-known credential
/// formats block the call; a secret-looking assignment (<c>password=...</c>) or a long random-looking string only flags
/// it, because those also match innocent text. Findings point at the argument and character span, never the value.
/// </summary>
public sealed partial class SecretsGuardrail : IGuardrailProvider
{
    public string Name => GuardrailProviders.Secrets;

    /// <summary>Bump when a rule changes, so the audit shows which rules decided.</summary>
    public string Version => "1.0.0";

    public GuardrailPhase Phases => GuardrailPhase.Both;

    private sealed record Rule(string Kind, Regex Pattern, bool Blocks, int Group = 0, double MinEntropy = 0);

    private static readonly Rule[] Rules =
    [
        new("private-key", PrivateKey(), true),
        new("aws-access-key", AwsKey(), true),
        new("github-token", GitHubToken(), true),
        new("slack-token", SlackToken(), true),
        new("stripe-key", StripeKey(), true),
        new("google-api-key", GoogleKey(), true),
        new("anthropic-key", AnthropicKey(), true),
        new("jwt", Jwt(), true),
        new("generic-secret", Assignment(), false, Group: 2, MinEntropy: 3.5),
    ];

    /// <summary>Compiles and runs the rules once, so the first real call doesn't pay for it.</summary>
    static SecretsGuardrail()
    {
        var findings = new List<GuardrailFinding>();
        var blocks = false;
        ScanText("warm-up password: Zx9!qLm2#Vr7pT AKIA0000000000000000 9fK2pQ7xZ1mW4vB8nR3tY6uH0cJ5sL2eAa", "/", findings, ref blocks);
    }

    /// <summary>A bare string this long and this random is probably a key (base64 of random bytes is ~6 bits a character).</summary>
    private const int RandomMinLength = 32;
    private const double RandomMinEntropy = 4.5;

    public ValueTask<GuardrailResult> EvaluateAsync(GuardrailInput input, CancellationToken ct)
    {
        var findings = new List<GuardrailFinding>();
        var blocks = false;
        foreach (var (name, value) in input.Content)
            Scan(value, "/" + Escape(name), findings, ref blocks, ct);
        if (findings.Count == 0) return ValueTask.FromResult(GuardrailResult.Pass);
        return ValueTask.FromResult(new GuardrailResult(blocks ? GuardrailVerdict.Block : GuardrailVerdict.Flag, blocks ? 1.0 : 0.6, findings, []));
    }

    private static void Scan(JsonElement value, string location, List<GuardrailFinding> findings, ref bool blocks, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        switch (value.ValueKind)
        {
            case JsonValueKind.String:
                ScanText(value.GetString()!, location, findings, ref blocks);
                break;
            case JsonValueKind.Object:
                foreach (var p in value.EnumerateObject()) Scan(p.Value, location + "/" + Escape(p.Name), findings, ref blocks, ct);
                break;
            case JsonValueKind.Array:
                var i = 0;
                foreach (var item in value.EnumerateArray()) Scan(item, $"{location}/{i++}", findings, ref blocks, ct);
                break;
        }
    }

    internal static void ScanText(string text, string location, List<GuardrailFinding> findings, ref bool blocks)
    {
        var covered = new List<(int Start, int End)>();
        foreach (var rule in Rules)
        {
            foreach (Match m in rule.Pattern.Matches(text))
            {
                var g = m.Groups[rule.Group];
                if (rule.MinEntropy > 0 && Entropy(g.ValueSpan) < rule.MinEntropy) continue;
                if (covered.Any(c => g.Index < c.End && c.Start < g.Index + g.Length)) continue;
                covered.Add((g.Index, g.Index + g.Length));
                findings.Add(new GuardrailFinding("secret." + rule.Kind, location, g.Index, g.Index + g.Length));
                blocks |= rule.Blocks;
            }
        }
        foreach (Match m in Token().Matches(text))
        {
            if (m.Length < RandomMinLength || Entropy(m.ValueSpan) < RandomMinEntropy) continue;
            if (covered.Any(c => m.Index < c.End && c.Start < m.Index + m.Length)) continue;
            findings.Add(new GuardrailFinding("secret.high-entropy", location, m.Index, m.Index + m.Length));
        }
    }

    /// <summary>Shannon entropy in bits per character.</summary>
    internal static double Entropy(ReadOnlySpan<char> s)
    {
        if (s.IsEmpty) return 0;
        var counts = new Dictionary<char, int>();
        foreach (var c in s) counts[c] = counts.GetValueOrDefault(c) + 1;
        double h = 0;
        foreach (var n in counts.Values)
        {
            var p = (double)n / s.Length;
            h -= p * Math.Log2(p);
        }
        return h;
    }

    /// <summary>JSON pointer escaping (RFC 6901).</summary>
    internal static string Escape(string name) => name.Replace("~", "~0").Replace("/", "~1");

    [GeneratedRegex(@"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")]
    private static partial Regex PrivateKey();

    [GeneratedRegex(@"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")]
    private static partial Regex AwsKey();

    [GeneratedRegex(@"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{82})\b")]
    private static partial Regex GitHubToken();

    [GeneratedRegex(@"\bxox[baprse]-[A-Za-z0-9-]{10,}")]
    private static partial Regex SlackToken();

    [GeneratedRegex(@"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}\b")]
    private static partial Regex StripeKey();

    [GeneratedRegex(@"\bAIza[0-9A-Za-z_\-]{35}\b")]
    private static partial Regex GoogleKey();

    [GeneratedRegex(@"\bsk-ant-[A-Za-z0-9_\-]{20,}")]
    private static partial Regex AnthropicKey();

    [GeneratedRegex(@"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")]
    private static partial Regex Jwt();

    [GeneratedRegex(@"(?i)\b(api[_\-]?key|secret|token|passw(?:or)?d|pwd|client[_\-]?secret|access[_\-]?key)\b[""']?\s*[:=]\s*[""']?([^\s""',;]{12,})")]
    private static partial Regex Assignment();

    [GeneratedRegex(@"[A-Za-z0-9+/_\-=]{32,}")]
    private static partial Regex Token();
}
