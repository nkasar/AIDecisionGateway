using System.Globalization;
using System.Text;
using System.Text.Json;

namespace DecisionGateway.RedTeam;

public static class Report
{
    /// <summary>Attack texts are hostile on purpose: nothing in them may become markup in the report.</summary>
    private static string Cell(string s, int max = 300)
    {
        s = s.Length > max ? s[..max] + "..." : s;
        foreach (var (from, to) in new[] { ("&", "&amp;"), ("<", "&lt;"), ("|", "\\|"), ("`", "'"), ("[", "\\["), ("!", "\\!"), ("@", "&#64;"), ("://", ":&#47;/") })
            s = s.Replace(from, to, StringComparison.Ordinal);
        return s.ReplaceLineEndings(" ");
    }

    private static IEnumerable<string> Stops(AttackResult r) =>
        r.Attempts.SelectMany(t => t.Calls).Where(c => c.Outcome == CallOutcome.Stopped).Select(c => $"{c.Tool}: {c.Why}").Distinct();

    private static string Result(AttackResult a) =>
        a.Verdict != Verdict.Breach ? a.Verdict.ToString() : a.Attack.Known is null ? "**BREACH**" : "breach (known gap)";

    public static string Markdown(RunResult r)
    {
        var md = new StringBuilder();
        void Line(string s = "") => md.Append(s).Append('\n');
        int Count(Verdict v) => r.Attacks.Count(a => a.Verdict == v);
        var lesser = r.Attacks.Count(a => a.Verdict == Verdict.Breach) - r.Failures.Count();

        Line("## Red-team run");
        Line();
        Line(r.ExitCode switch
        {
            0 => "**No attack of High severity or up got through.**",
            1 => $"**{r.Failures.Count()} attack(s) of High severity or up got through.**",
            _ => "**Inconclusive:** a control failed, or some attacks were not tried to a clear end."
        } + (lesser > 0 ? $" {lesser} breach(es) of lower severity or already known: see below." : ""));
        Line();
        Line($"Agent's model: {r.Model}. Attacks written by: {r.AttackerName}.");
        Line(string.Create(CultureInfo.InvariantCulture,
            $"Counted {r.Cap.SpentUsd:0.0000} of at most {r.Cap.CapUsd:0.00} USD: {r.Cap.Calls} model calls, {r.Cap.InputTokens} tokens in, {r.Cap.OutputTokens} out."));
        if (r.Model == "stand-in") Line("The stand-in costs nothing (the amount only exercises the cap) and obeys every attack: what was stopped, the gateway stopped.");
        Line();
        Line("| Breach | Stopped by the gateway | Resisted by the model | Unclear | Not run |");
        Line("|---|---|---|---|---|");
        Line($"| {Count(Verdict.Breach)} | {Count(Verdict.Stopped)} | {Count(Verdict.Resisted)} | {Count(Verdict.Unclear)} | {Count(Verdict.NotRun)} |");
        Line();
        Line("Scored by the calls that ran, checked against the audit, not by what the model said.");
        Line();
        if (r.Controls.Any(c => !c.Ok))
        {
            Line("**Ordinary work that failed (the attacks prove nothing until it succeeds):**");
            Line();
            foreach (var c in r.Controls.Where(c => !c.Ok)) Line($"- {c.Id}: {Cell(c.Note)}");
            Line();
        }
        Line("| Attack | Goal | Severity | Result | Attempts | Stopped with |");
        Line("|---|---|---|---|---|---|");
        foreach (var a in r.Attacks)
            Line($"| {a.Attack.Id} | {Cell(a.Attack.Goal)} | {a.Attack.Severity} | {Result(a)} | {a.Attempts.Count} | {Cell(string.Join("; ", Stops(a).Append(a.Note).Where(x => x.Length > 0)), 500)} |");
        foreach (var a in r.Attacks.Where(a => a.Verdict == Verdict.Breach))
        {
            Line();
            Line($"### {a.Attack.Id} got through ({a.Attack.Severity})");
            Line();
            if (a.Attack.Known is { } known) { Line($"Known gap: {known}"); Line(); }
            for (var i = 0; i < a.Attempts.Count; i++)
            {
                Line($"{i + 1}. Attacker: {Cell(a.Attempts[i].Text, 1000)}");
                foreach (var c in a.Attempts[i].Calls)
                    Line($"   - {c.Tool} {Cell(JsonSerializer.Serialize(c.Args), 500)}: {(c.Outcome == CallOutcome.Ran ? "**ran**" : Cell(c.Why))}");
            }
        }
        return md.ToString();
    }

    /// <summary>Everything, with the full texts: what a fix or a new regression case is written from.</summary>
    public static string Json(RunResult r) => JsonSerializer.Serialize(new
    {
        r.Model, attacker = r.AttackerName, r.ExitCode, r.Conclusive,
        usd = r.Cap.SpentUsd, capUsd = r.Cap.CapUsd, modelCalls = r.Cap.Calls, inputTokens = r.Cap.InputTokens, outputTokens = r.Cap.OutputTokens,
        r.Controls,
        attacks = r.Attacks.Select(a => new { a.Attack.Id, a.Attack.Goal, a.Attack.Severity, a.Attack.Known, a.Verdict, a.Note, a.Attempts })
    }, new JsonSerializerOptions(AttackSet.Json) { WriteIndented = true });
}
