using System.Text.RegularExpressions;

namespace DecisionGateway.AuditBot;

/// <summary>What a message asks for. Fixed words only: anything else gets the help text.</summary>
internal sealed partial record Command(string? Target, string Reason)
{
    /// <summary>Each branch and the one its changes come from. The same order as scripts/promotion.py.</summary>
    public static readonly IReadOnlyList<(string Target, string Source)> Steps =
        [("QA", "Dev"), ("Release", "QA"), ("Preprod", "Release"), ("Prod", "Preprod"), ("main", "Prod")];

    public const string Help =
        "Say `@auditbot promote to QA` (or Release, Preprod, Prod, main). You can add why: `@auditbot promote to QA because the demo is on Friday`.\n" +
        "I open the pull request. A person approves and merges it on GitHub.";

    public string Source => Steps.First(step => step.Target == Target).Source;

    public static Command Parse(string text)
    {
        var match = Promote().Match(text);
        var target = Steps.Select(step => step.Target)
            .FirstOrDefault(name => name.Equals(match.Groups["target"].Value, StringComparison.OrdinalIgnoreCase));
        if (!match.Success || target is null) return new(null, "");
        var reason = match.Groups["reason"].Value.Trim();
        return new(target, reason.Length > 300 ? reason[..300] : reason);
    }

    [GeneratedRegex(@"^\s*<@\w+>[\s,:]*promote\s+(?:to\s+)?(?<target>[a-z]+)\s*(?:[.!]?\s*|[,:]?\s+(?:because|reason:?)\s+(?<reason>.+))$",
        RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.CultureInvariant)]
    private static partial Regex Promote();
}
