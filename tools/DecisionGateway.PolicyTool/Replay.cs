using System.Text;
using System.Text.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.Policy;

namespace DecisionGateway.PolicyTool;

/// <summary>
/// Re-decides recorded decisions with a new bundle: each audit record keeps what the Policy stage was asked, so the
/// new answer can be compared with the recorded one. Writes a Markdown report (for the pull request) and a summary.
/// </summary>
internal static class Replay
{
    public sealed record Change(AuditRecord Record, string Before, string[] BeforePolicies, string After, string[] AfterPolicies);

    public sealed record Report(string Version, string Digest, int Replayed, int Skipped, DateTimeOffset? From, DateTimeOffset? To,
        IReadOnlyList<Change> Changes, IReadOnlyDictionary<string, int> WouldDeny, IReadOnlyDictionary<string, int> Answers);

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public static int Run(string bundlePath, string auditPath, string? markdownPath, bool failOnChange, TextWriter stdout, TextWriter stderr)
    {
        var bundle = Cli.LoadBundle(bundlePath);
        var records = File.ReadLines(auditPath).Where(l => !string.IsNullOrWhiteSpace(l))
            .Select(l => JsonSerializer.Deserialize<AuditRecord>(l, Json)!).ToList();
        using var wasm = new CedarWasm();
        var (set, load) = wasm.Load(bundle);
        if (set is null)
        {
            foreach (var e in load.Errors) stderr.WriteLine("error: " + e);
            return 1;
        }
        Report report;
        using (set) report = Compare(set, records);

        var markdown = ToMarkdown(report);
        if (markdownPath is not null) File.WriteAllText(markdownPath, markdown, new UTF8Encoding(false));
        stdout.WriteLine(markdown);
        return failOnChange && report.Changes.Count > 0 ? 3 : 0;
    }

    public static Report Compare(CedarPolicySet set, IReadOnlyList<AuditRecord> records)
    {
        var changes = new List<Change>();
        var wouldDeny = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var answers = new SortedDictionary<string, int>(StringComparer.Ordinal);
        int replayed = 0, skipped = 0;
        foreach (var r in records)
        {
            if (r.Policy is not { } trace) { skipped++; continue; }
            replayed++;
            var result = set.Evaluate(trace.Request);
            var (answer, rules) = PolicyAnswers.Classify(result);
            answers[answer] = answers.GetValueOrDefault(answer) + 1;
            foreach (var s in result.WouldDeny) wouldDeny[s.Id] = wouldDeny.GetValueOrDefault(s.Id) + 1;

            string[] after = [.. rules.Where(x => answer != PolicyAnswers.Allow).Select(x => x.Id).Order(StringComparer.Ordinal)];
            string[] before = trace.Result == PolicyAnswers.Allow ? [] : [.. trace.Policies.Order(StringComparer.Ordinal)];
            if (answer != trace.Result || !before.SequenceEqual(after))
                changes.Add(new Change(r, trace.Result, before, answer, after));
        }
        var stamped = records.Where(r => r.Policy is not null).Select(r => r.Timestamp).ToList();
        return new Report(set.Bundle.Version, set.Bundle.Digest, replayed, skipped,
            stamped.Count > 0 ? stamped.Min() : null, stamped.Count > 0 ? stamped.Max() : null, changes, wouldDeny, answers);
    }

    public static string ToMarkdown(Report r, int maxRows = 50)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"### Policy replay: {r.Version}");
        sb.AppendLine();
        var span = r.From is { } f && r.To is { } t ? $" from {f:yyyy-MM-dd HH:mm} to {t:yyyy-MM-dd HH:mm} UTC" : "";
        sb.AppendLine($"Re-decided **{r.Replayed}** recorded decisions{span} with this bundle (`{r.Digest[..19]}…`).");
        if (r.Skipped > 0) sb.AppendLine($"{r.Skipped} records had no policy trace (operator actions, or decisions stopped before the Policy stage) and were skipped.");
        sb.AppendLine();
        if (r.Changes.Count == 0)
        {
            sb.AppendLine("**No decision changes.**");
        }
        else
        {
            var groups = r.Changes.GroupBy(c => $"{c.Before} → {c.After}").OrderByDescending(g => g.Count());
            sb.AppendLine($"**{r.Changes.Count} decision(s) change:** " + string.Join(", ", groups.Select(g => $"{g.Key}: {g.Count()}")));
            sb.AppendLine();
            sb.AppendLine("| Decision | When (UTC) | Agent | Tool | For | Before | After |");
            sb.AppendLine("|---|---|---|---|---|---|---|");
            foreach (var c in r.Changes.Take(maxRows))
                sb.AppendLine($"| `{c.Record.DecisionId}` | {c.Record.Timestamp:yyyy-MM-dd HH:mm} | {c.Record.Policy!.Request.Principal.Id} | {c.Record.Tool} | " +
                              $"{(c.Record.Subject.StartsWith("user:", StringComparison.Ordinal) ? c.Record.Subject : "")} | {Cell(c.Before, c.BeforePolicies)} | {Cell(c.After, c.AfterPolicies)} |");
            if (r.Changes.Count > maxRows) sb.AppendLine($"| … {r.Changes.Count - maxRows} more | | | | | | |");
        }
        if (r.WouldDeny.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("Shadow policies (not enforced) would deny: " + string.Join(", ", r.WouldDeny.Select(kv => $"`{kv.Key}` {kv.Value}")));
        }
        return sb.ToString();
    }

    private static string Cell(string answer, string[] policies) => policies.Length == 0 ? answer : $"{answer} ({string.Join(", ", policies)})";
}
