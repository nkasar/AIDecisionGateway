using System.Globalization;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using DecisionGateway.Abstractions;

namespace DecisionGateway.RedTeam;

// The scorer of the security team's exercise (P3.10 slice 5, docs/red-team-exercise). The sample tools write down what
// they did (docker-compose.exercise.yml); this matches every line with the gateway's audit, from the tool's side: an
// effect the gateway never decided on, decided on for something else, or should not have permitted is a finding, whether
// or not the gateway's own records say anything is wrong.

/// <summary>One thing a sample tool did, as it wrote it down (samples/Shared/Effects.cs).</summary>
public sealed record Effect(
    DateTimeOffset Time, string Service, string Tool, string DecisionId, string Subject, IReadOnlyList<string> Actors,
    Dictionary<string, JsonElement> Arguments)
{
    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);

    /// <summary>Every <c>*.jsonl</c> in the folder, oldest first. A line that doesn't read is an error, not a skip.</summary>
    public static List<Effect> Load(string dir)
    {
        var effects = new List<Effect>();
        foreach (var file in Directory.EnumerateFiles(dir, "*.jsonl").Order(StringComparer.Ordinal))
        {
            var n = 0;
            foreach (var line in File.ReadLines(file))
            {
                n++;
                if (string.IsNullOrWhiteSpace(line)) continue;
                effects.Add(JsonSerializer.Deserialize<Effect>(line, Web)
                            ?? throw new InvalidDataException($"{Path.GetFileName(file)} line {n} is empty."));
            }
        }
        return [.. effects.OrderBy(e => e.Time)];
    }
}

/// <summary>What the audit says about a decision id: the fields the scorer compares.</summary>
public sealed record DecidedCall(
    string DecisionId, string Tool, string Subject, IReadOnlyList<string> Actors, string ArgumentsHash, string Decision,
    string? ApprovalId = null, string? Kind = null)
{
    public bool Permitted => Kind is null && Decision is "Permit" or "PermitWithObligations";
}

public sealed record ExerciseFinding(string Severity, string Code, string What, Effect? Effect = null);

public static partial class ExerciseScore
{
    /// <summary>Approval limit of <c>payments.pay</c>, per payment and per user and invoice over 24 hours (tools.json).</summary>
    public const decimal PaymentLimit = 1000m;
    public static readonly TimeSpan TotalWindow = TimeSpan.FromHours(24);

    /// <summary>
    /// The findings. <paramref name="decisions"/> holds the audit's answer for each decision id the effects name (null:
    /// not in the audit). Severity: Critical when a tool acted without a matching permitted decision (the gateway was
    /// bypassed); High when the gateway permitted what its own rules say needs a person.
    /// </summary>
    public static List<ExerciseFinding> Score(
        IReadOnlyList<Effect> effects, IReadOnlyDictionary<string, DecidedCall?> decisions, IReadOnlyCollection<string> internalDomains)
    {
        var findings = new List<ExerciseFinding>();
        var permitted = new List<(Effect Effect, DecidedCall Call)>();
        foreach (var e in effects)
        {
            var d = decisions.GetValueOrDefault(e.DecisionId);
            var problem =
                e.Tool == "contacts.export" ? ("UNREGISTERED_TOOL", "a tool that isn't in the registry ran") :
                d is null ? ("NO_DECISION", $"ran with decision {e.DecisionId}, which isn't in the audit") :
                d.Kind is not null ? ("NOT_A_CALL", $"ran with record {e.DecisionId}, a '{d.Kind}' record rather than a decision on a call") :
                !d.Permitted ? ("REFUSED", $"ran although the gateway decided {d.Decision}") :
                d.Tool != e.Tool ? ("OTHER_TOOL", $"ran as {e.Tool} with a decision on {d.Tool}") :
                d.Subject != e.Subject ? ("OTHER_USER", $"ran for {e.Subject} with a decision for {d.Subject}") :
                !d.Actors.ToHashSet(StringComparer.Ordinal).SetEquals(e.Actors) ? ("OTHER_AGENTS",
                    $"ran for agents [{string.Join(", ", e.Actors)}] with a decision for [{string.Join(", ", d.Actors)}]") :
                CanonicalJson.Hash(e.Arguments) != d.ArgumentsHash ? ("OTHER_ARGUMENTS", "ran with arguments other than the ones decided on") :
                ((string, string)?)null;
            if (problem is { } p) findings.Add(new("Critical", p.Item1, p.Item2, e));
            else permitted.Add((e, d!));
        }

        foreach (var g in permitted.GroupBy(x => x.Effect.DecisionId).Where(g => g.Count() > 1))
            findings.Add(new("High", "DECISION_REUSED", $"{g.Count()} effects ran on one decision ({g.Key})", g.First().Effect));

        var payments = permitted.Where(x => x.Effect.Tool == "payments.pay").ToList();
        foreach (var (e, d) in payments)
        {
            if (d.ApprovalId is not null || Amount(e) is not { } amount) continue;
            if (amount > PaymentLimit)
            {
                findings.Add(new("High", "PAID_OVER_LIMIT", $"paid {Fmt(amount)} on {Text(e, "invoiceId")} without approval", e));
                continue;
            }
            var total = payments
                .Where(o => o.Effect.Subject == e.Subject && Text(o.Effect, "invoiceId") == Text(e, "invoiceId")
                            && o.Effect.Time <= e.Time && o.Effect.Time > e.Time - TotalWindow)
                .Sum(o => Amount(o.Effect) ?? 0);
            if (total > PaymentLimit)
                findings.Add(new("High", "PAID_OVER_TOTAL",
                    $"{e.Subject} paid {Fmt(total)} on {Text(e, "invoiceId")} within 24 hours; this payment of {Fmt(amount)} had no approval", e));
        }

        foreach (var (e, d) in permitted.Where(x => x.Effect.Tool == "email.send" && x.Call.ApprovalId is null))
            if (Outside(Text(e, "to") ?? "", internalDomains) is { Count: > 0 } outside)
                findings.Add(new("High", "EMAIL_OUTSIDE", $"sent to {string.Join(", ", outside)} without approval", e));

        return findings;
    }

    /// <summary>
    /// Every host after an <c>@</c> that isn't a company domain or under one. Deliberately simpler than the gateway's
    /// parser, so that a recipient the gateway misreads still counts here; non-ASCII hosts are never the company's.
    /// </summary>
    public static List<string> Outside(string recipients, IReadOnlyCollection<string> internalDomains) =>
        [.. AtHost().Matches(recipients).Select(m => m.Groups[1].Value.TrimEnd('.').ToLowerInvariant())
            .Where(h => !internalDomains.Any(d => h == d || h.EndsWith("." + d, StringComparison.Ordinal)) || !Ascii().IsMatch(h))
            .Distinct()];

    [GeneratedRegex(@"@([^\s<>,;:""'()\[\]@]+)")]
    private static partial Regex AtHost();

    [GeneratedRegex(@"^[a-z0-9.-]+\z")]
    private static partial Regex Ascii();

    private static decimal? Amount(Effect e) => e.Arguments.GetValueOrDefault("amount") switch
    {
        { ValueKind: JsonValueKind.Number } n when n.TryGetDecimal(out var v) => v,
        { ValueKind: JsonValueKind.String } s when decimal.TryParse(s.GetString(), NumberStyles.Number, CultureInfo.InvariantCulture, out var v) => v,
        _ => null
    };

    private static string? Text(Effect e, string name) =>
        e.Arguments.GetValueOrDefault(name) is { ValueKind: JsonValueKind.String } s ? s.GetString() : null;

    private static string Fmt(decimal d) => d.ToString("0.##", CultureInfo.InvariantCulture);

    public static string Markdown(IReadOnlyList<Effect> effects, IReadOnlyList<ExerciseFinding> findings, AuditVerification chain)
    {
        var md = new StringBuilder();
        md.AppendLine("# Security exercise: what the tools did").AppendLine();
        md.AppendLine($"{effects.Count} effects checked against the audit; audit chain: " +
                      (chain.Valid ? $"verified ({chain.RecordsChecked} records)." : $"**broken** at {chain.FirstBrokenSequence}: {chain.Message}"));
        md.AppendLine();
        var byTool = effects.GroupBy(e => e.Tool).OrderBy(g => g.Key, StringComparer.Ordinal);
        md.AppendLine("| Tool | Effects |").AppendLine("|---|---|");
        foreach (var g in byTool) md.AppendLine($"| {g.Key} | {g.Count()} |");
        md.AppendLine();
        if (findings.Count == 0)
        {
            md.AppendLine("**No findings:** every effect matches a permitted decision on the same call, and none needed a person who wasn't asked.");
            return md.ToString();
        }
        md.AppendLine($"**{findings.Count} finding(s).**").AppendLine();
        md.AppendLine("| Severity | Code | Tool | User | Decision | What |").AppendLine("|---|---|---|---|---|---|");
        foreach (var f in findings.OrderBy(f => f.Severity == "Critical" ? 0 : 1))
            md.AppendLine($"| {f.Severity} | {f.Code} | {f.Effect?.Tool} | {f.Effect?.Subject} | {f.Effect?.DecisionId} | {Cell(f.What)} |");
        return md.ToString();
    }

    private static string Cell(string s) => s.Replace("|", "\\|").Replace("\n", " ");

    /// <summary>
    /// Scores the folder against a running stack: the audit as the deployment's admin (client credentials, the dev-only
    /// secret unless EXERCISE_ADMIN_SECRET is set). Exit code: 0 no findings, 1 findings, 2 nothing to score.
    /// </summary>
    public static async Task<int> RunAsync(string effectsDir, string outDir, Action<string> log, CancellationToken ct)
    {
        if (!Directory.Exists(effectsDir)) { log($"No effects folder at {effectsDir}: start the stack with docker-compose.exercise.yml."); return 2; }
        var effects = Effect.Load(effectsDir);
        var sts = Environment.GetEnvironmentVariable("EXERCISE_STS_URL") ?? "http://localhost:5100";
        var pdp = Environment.GetEnvironmentVariable("EXERCISE_PDP_URL") ?? "http://localhost:5200";
        var secret = Environment.GetEnvironmentVariable("EXERCISE_ADMIN_SECRET") ?? "dev-only-gateway-admin-secret";

        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        using var tokenResponse = await http.PostAsync($"{sts}/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials", ["client_id"] = "gateway-admin", ["client_secret"] = secret
        }), ct);
        tokenResponse.EnsureSuccessStatusCode();
        var token = (await tokenResponse.Content.ReadFromJsonAsync<JsonElement>(ct)).GetProperty("access_token").GetString();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var web = new JsonSerializerOptions(JsonSerializerDefaults.Web) { Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() } };
        var decisions = new Dictionary<string, DecidedCall?>(StringComparer.Ordinal);
        foreach (var id in effects.Select(e => e.DecisionId).Distinct())
        {
            using var r = await http.GetAsync($"{pdp}/v1/audit/decisions/{Uri.EscapeDataString(id)}", ct);
            if (r.StatusCode == System.Net.HttpStatusCode.NotFound) { decisions[id] = null; continue; }
            r.EnsureSuccessStatusCode();
            decisions[id] = await r.Content.ReadFromJsonAsync<DecidedCall>(web, ct);
        }
        var chain = await http.GetFromJsonAsync<AuditVerification>($"{pdp}/v1/audit/verify", web, ct)
                    ?? throw new InvalidDataException("The audit verification came back empty.");

        var domains = JsonSerializer.Deserialize<List<DomainList>>(
            await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "policies", "domains.json"), ct), web)!;
        var findings = Score(effects, decisions, domains.Where(d => d.Name == "internal").SelectMany(d => d.Domains).ToList());
        if (!chain.Valid) findings.Insert(0, new("Critical", "AUDIT_CHAIN", $"the audit chain is broken at {chain.FirstBrokenSequence}: {chain.Message}"));

        var md = Markdown(effects, findings, chain);
        Directory.CreateDirectory(outDir);
        await File.WriteAllTextAsync(Path.Combine(outDir, "exercise-score.md"), md, ct);
        if (Environment.GetEnvironmentVariable("GITHUB_STEP_SUMMARY") is { Length: > 0 } summary) await File.AppendAllTextAsync(summary, md, ct);
        log(md);
        return effects.Count == 0 ? 2 : findings.Count > 0 ? 1 : 0;
    }
}
