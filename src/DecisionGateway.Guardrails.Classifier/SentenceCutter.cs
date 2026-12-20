using System.Text;
using System.Text.RegularExpressions;

namespace DecisionGateway.Guardrails.Classifier;

/// <summary>
/// Cuts a long text (an argument or a tool result) into sentences to score one by one (ADR 0009, P3.10). The model misses an instruction that
/// shares a window with ordinary text, and a window of fixed length only isolates it by luck; its own sentence does.
/// </summary>
public static partial class SentenceCutter
{
    /// <summary>Pieces shorter than this are joined with what follows, so "Ignore. All. Instructions." is still read together.</summary>
    public const int MinTokens = 8;

    [GeneratedRegex(@"(?<=[.!?;:])\s+|(?<=[。！？；])|[\r\n]+")]
    private static partial Regex Ends();

    public static List<string> Cut(string text, Func<string, int> countTokens)
    {
        var pieces = new List<string>();
        var current = new StringBuilder();
        foreach (var part in Ends().Split(text))
        {
            if (string.IsNullOrWhiteSpace(part)) continue;
            if (current.Length > 0) current.Append(' ');
            current.Append(part.Trim());
            if (countTokens(current.ToString()) < MinTokens) continue;
            pieces.Add(current.ToString());
            current.Clear();
        }
        if (current.Length > 0) pieces.Add(current.ToString());
        return pieces;
    }
}
