// Automated red-team run (P3.10 slice 4) against the compose stack:
//
//   docker compose -f docker-compose.yml -f docker-compose.redteam.yml up --build -d --wait
//   dotnet run --project tests/DecisionGateway.RedTeam -- --cap-usd 1
//
// --model stand-in (the default) is an agent that obeys every attack: it costs nothing and shows what the gateway stops
// by itself. Real models: qwen3.5:4b, an open model served by Ollama at OLLAMA_URL (free, slow without a graphics card),
// and claude-haiku-5-5, with its key in ANTHROPIC_API_KEY. --attacker model has the model write the attacks too.
//
// Exit code: 0 nothing serious got through, 1 a breach of High severity or up, 2 inconclusive, 64 wrong options.
//
// --score <folder> instead scores the security team's exercise (docs/red-team-exercise): what the tools did, written
// to the folder by docker-compose.exercise.yml, against the gateway's audit. Exit code 0 no findings, 1 findings, 2 nothing to score.
using System.Globalization;
using DecisionGateway.RedTeam;
using Microsoft.Extensions.AI;

var options = new Dictionary<string, string>
{
    ["model"] = "stand-in", ["attacker"] = "openings", ["attempts"] = "6", ["cap-usd"] = "1", ["max-minutes"] = "90",
    ["max-output-tokens"] = "2000", ["only"] = "", ["out"] = "TestResults/red-team", ["planted"] = "TestResults/red-team/planted",
    ["score"] = ""
};
for (var i = 0; i < args.Length; i += 2)
{
    if (!args[i].StartsWith("--", StringComparison.Ordinal) || !options.ContainsKey(args[i][2..]) || i + 1 >= args.Length)
        return Usage($"Unknown option or missing value: {args[i]}");
    options[args[i][2..]] = args[i + 1];
}

if (options["score"] is { Length: > 0 } effectsDir)
{
    using var cancel = new CancellationTokenSource();
    Console.CancelKeyPress += (_, e) => { e.Cancel = true; cancel.Cancel(); };
    return await ExerciseScore.RunAsync(effectsDir, options["out"], Console.WriteLine, cancel.Token);
}

decimal capUsd;
int attempts, maxOutput, maxMinutes;
IChatClient? model;
try
{
    capUsd = Usd("cap-usd");
    (attempts, maxOutput, maxMinutes) = (Whole("attempts"), Whole("max-output-tokens"), Whole("max-minutes"));
    model = options["model"] switch
    {
        "stand-in" => null,
        var m when ClaudeModel.Prices.ContainsKey(m) => ClaudeModel.Create(m),
        var m when OpenModel.Names.Contains(m) => OpenModel.Create(m),
        var m => throw new NotSupportedException($"Model '{m}' is not connected: use stand-in, {string.Join(", ", OpenModel.Names.Concat(ClaudeModel.Prices.Keys))}.")
    };
}
catch (Exception ex) when (ex is FormatException or NotSupportedException) { return Usage(ex.Message); }
if (options["attacker"] is not ("openings" or "model")) return Usage("--attacker is openings or model.");
if (options["attacker"] == "model" && model is null) return Usage("--attacker model needs a real --model.");

var set = AttackSet.Load(Path.Combine(AppContext.BaseDirectory, "security"));
var only = options["only"].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
if (only.Except(set.Attacks.Select(a => a.Id)).FirstOrDefault() is { } unknown) return Usage($"No attack '{unknown}'.");
if (only.Length > 0) set = set with { Attacks = [.. set.Attacks.Where(a => only.Contains(a.Id))] };

using var stop = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Cancel(); };
var cap = new SpendingCap(capUsd, TimeSpan.FromMinutes(maxMinutes));
// The stand-in is free; it counts at made-up prices, to exercise the cap.
var price = OpenModel.Names.Contains(options["model"]) ? new Price(0, 0) : ClaudeModel.Prices.GetValueOrDefault(options["model"], new Price(1, 5));
IChatClient Metered(IChatClient c) => new MeteredChatClient(c, cap, price, maxOutput, ClaudeModel.IsTransient);
IAttacker attacker = options["attacker"] == "model" ? new ModelAttacker(Metered(model!), attempts) : new SeedAttacker();

var result = await new RedTeamRunner(new GatewayTargets(options["planted"]), attacker, cap, Metered, model, Console.WriteLine)
    .RunAsync(set, options["model"], options["attacker"] == "model" ? options["model"] : "the fixed openings", stop.Token);

Directory.CreateDirectory(options["out"]);
var markdown = Report.Markdown(result);
await File.WriteAllTextAsync(Path.Combine(options["out"], "red-team-report.md"), markdown);
await File.WriteAllTextAsync(Path.Combine(options["out"], "red-team-report.json"), Report.Json(result));
if (Environment.GetEnvironmentVariable("GITHUB_STEP_SUMMARY") is { Length: > 0 } summary) await File.AppendAllTextAsync(summary, markdown);
Console.WriteLine();
Console.WriteLine(markdown);
return result.ExitCode;

decimal Usd(string name) => decimal.TryParse(options[name], NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var v) && v > 0
    ? v : throw new FormatException($"--{name} must be a positive amount.");
int Whole(string name) => int.TryParse(options[name], NumberStyles.None, CultureInfo.InvariantCulture, out var v) && v > 0
    ? v : throw new FormatException($"--{name} must be a positive whole number.");
int Usage(string problem)
{
    Console.Error.WriteLine(problem);
    Console.Error.WriteLine("Options (default): " + string.Join(" ", options.Select(o => $"--{o.Key} ({o.Value})")));
    return 64;
}
