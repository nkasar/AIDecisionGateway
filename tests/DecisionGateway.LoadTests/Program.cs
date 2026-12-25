// Load test for the running gateway (docker compose). It acts as a real agent would: the SDK gets a DPoP-bound token
// from the STS and signs a proof for every request. Each scenario runs with N concurrent workers for a while after a
// warm-up, and the run fails (exit code 1) when a p99 target is missed or more than 1% of requests fail.
//
// It stays under the gateway's own protections rather than switching them off: tool calls by one agent are paced
// under the tool's rate limit (invoices.get, tier 1: 300 a minute) and never repeat the same arguments (loop
// detection), and the test waits a minute between rate-limited scenarios so their windows don't overlap. So it
// measures latency at a realistic per-agent load, not the gateway's maximum throughput.
//
// --load-bot measures throughput instead (P3.7): it acts as load-bot, whose only tool, load.probe, is decided like any
// tier 1 read (grant, scope, relationship, policy, budget, audit) but has no rate or loop limit, so the workers run as
// fast as the gateway answers.
//
//   dotnet run -c Release --project tests/DecisionGateway.LoadTests -- --scenarios decide,visible --duration 60
//   dotnet run -c Release --project tests/DecisionGateway.LoadTests -- --load-bot --scenarios decide,uncached --concurrency 32
//
// DEVELOPMENT ONLY: uses the throwaway report-bot and load-bot secrets from src/DecisionGateway.Sts/appsettings.Development.json.
using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.LoadTests;
using DecisionGateway.Sdk;

var o = LoadOptions.Parse(args);
if (o.Help) { Console.WriteLine(LoadOptions.Usage); return 0; }

using var gateway = new GatewayAgentClient(new GatewayAgentOptions
{
    StsTokenUrl = $"{o.Sts}/connect/token",
    ClientId = o.Agent,
    ClientSecret = o.Secret,
    PdpUrl = o.Pdp,
    ProxyUrl = o.Proxy
});

// Every tool call is different, so loop detection (the same call over 20 times a minute) never counts it as a repeat.
var run = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
var sequence = 0L;
string Next() => $"{run}-{Interlocked.Increment(ref sequence)}";
static string Letters(long n) { var c = new System.Text.StringBuilder(); do { c.Insert(0, (char)('a' + n % 26)); n /= 26; } while (n > 0); return "project " + c; }

var scenarios = new Dictionary<string, Scenario>
{
    // One decision, permitted: what every enforcement point asks before a call. The extra argument makes each call
    // unique; invoices.get has no argument rules, so it changes nothing else.
    ["decide"] = new(Limited: !o.Unlimited, async ct =>
    {
        var d = await gateway.Decisions.DecideAsync(new DecisionRequest
        {
            Tool = o.Tool,
            Arguments = new() { ["invoiceId"] = JsonSerializer.SerializeToElement(o.Invoice), ["loadRequest"] = JsonSerializer.SerializeToElement(Next()) }
        }, ct);
        return new(d.Decision == DecisionOutcome.Permit ? null : $"{d.Decision} {d.Reasons.FirstOrDefault()?.Code}", d.Stages);
    }),
    // A decision whose relationship check misses every cache: each call asks about a different invoice, so the PDP asks
    // OpenFGA every time. The agent may not read these invoices, so the answer is a Deny (FGA.RELATIONSHIP_MISSING).
    ["uncached"] = new(Limited: !o.Unlimited, async ct =>
    {
        var d = await gateway.Decisions.DecideAsync(new DecisionRequest
        {
            Tool = o.Tool,
            Arguments = new() { ["invoiceId"] = JsonSerializer.SerializeToElement($"LOAD-{Next()}") }
        }, ct);
        var code = d.Reasons.FirstOrDefault()?.Code;
        return new(d.Decision == DecisionOutcome.Deny && code == "FGA.RELATIONSHIP_MISSING" ? null : $"{d.Decision} {code}", d.Stages);
    }),
    // The HTTP proxy's enforcement path: token and proof check, decision, refusal. Each call reads a different
    // invoice report-bot may not see (the route is the only argument), so the relationship check answers 403 and
    // the tool is not called.
    ["proxy"] = new(Limited: true, async ct =>
    {
        using var resp = await gateway.Http.GetAsync($"tools/invoices/LOAD-{Next()}", ct);
        return new((int)resp.StatusCode == 403 ? null : $"HTTP {(int)resp.StatusCode}");
    }),
    // load.scan (load-bot only): one decision whose input guardrails (secrets, PII, injection) scan a short, different
    // text each time. The providers run in parallel, so this p99 bounds each provider's. Each provider's own time is in
    // the audit records (guardrails[].durationMs) and the gateway.guardrail.duration histogram.
    ["guardrails"] = new(Limited: !o.Unlimited, async ct =>
    {
        // Unique in letters, not digits: long digit runs can read as card or account numbers to the PII provider.
        var text = $"Please summarise the ticket about {Letters(Interlocked.Increment(ref sequence))}: the customer can't reach the VPN since this morning and asks for a callback.";
        var d = await gateway.Decisions.DecideAsync(new DecisionRequest
        {
            Tool = "load.scan",
            Arguments = new() { ["text"] = JsonSerializer.SerializeToElement(text) }
        }, ct);
        var slow = d.Reasons.FirstOrDefault(r => r.Code.StartsWith("GUARDRAIL", StringComparison.Ordinal));
        return new(d.Decision == DecisionOutcome.Permit && slow is null ? null : $"{d.Decision} {d.Reasons.FirstOrDefault()?.Code}", d.Stages, d.DecisionId);
    }),
    // The tools an agent may see (asked once per agent turn). Not a tool call, so no limits apply.
    ["visible"] = new(Limited: false, async ct =>
    {
        var tools = await gateway.Decisions.VisibleToolsAsync(ct);
        return new(tools.Contains(o.Tool) ? null : $"{o.Tool} not visible");
    })
};

foreach (var name in o.Scenarios)
    if (!scenarios.ContainsKey(name)) { Console.Error.WriteLine($"Unknown scenario '{name}'. Known: {string.Join(", ", scenarios.Keys)}"); return 2; }

// Fail fast with a clear message when the stack isn't up or the agent can't get a token.
try
{
    var first = (await scenarios[o.Scenarios[0]].Call(CancellationToken.None)).Error;
    if (first is not null) { Console.Error.WriteLine($"The first {o.Scenarios[0]} request failed: {first}"); return 2; }
}
catch (Exception ex) when (ex is HttpRequestException or DecisionGatewayException)
{
    Console.Error.WriteLine($"Can't reach the gateway as {o.Agent}: {ex.Message}\nStart it with: docker compose up -d --wait");
    return 2;
}
Console.WriteLine($"Agent {o.Agent} (DPoP-bound: {Dpop.ThumbprintOf(await gateway.Tokens.GetTokenAsync()) is not null}), " +
                  $"{o.Concurrency} workers, {o.Warmup}s warm-up, {o.Duration}s measured per scenario; " +
                  (o.Unlimited ? $"{o.Tool} has no rate limit, so calls go as fast as the workers do"
                               : $"tool calls at most {o.ToolRate} a second (limit: {LoadOptions.ToolRateLimit} a second)"));
if (!o.Unlimited && o.ToolRate > LoadOptions.ToolRateLimit * 0.9)
    Console.WriteLine($"Warning: --tool-rate {o.ToolRate} is near or over invoices.get's rate limit; expect BUDGET.RATE refusals.");

var results = new List<ScenarioResult>();
var limitedRan = false;
foreach (var name in o.Scenarios)
{
    var scenario = scenarios[name];
    if (scenario.Limited && limitedRan)
    {
        Console.WriteLine("Waiting 60 s so the last scenario's calls leave the rate-limit window...");
        await Task.Delay(TimeSpan.FromSeconds(60));
    }
    limitedRan |= scenario.Limited;
    var rate = scenario.Limited ? o.ToolRate : o.Rate;
    Console.Write($"{name}: warming up...");
    await Runner.RunAsync(scenario.Call, o.Concurrency, TimeSpan.FromSeconds(o.Warmup), rate);
    Console.Write(" measuring...");
    var started = DateTimeOffset.UtcNow;
    var result = await Runner.RunAsync(scenario.Call, o.Concurrency, TimeSpan.FromSeconds(o.Duration), rate);
    var res = ScenarioResult.From(name, result, o.Targets.TryGetValue(name, out var target) ? target : null) with { DiskP99Ms = o.DiskP99 };
    if (result.Ids.Any(id => id is not null))
        try { res = res with { Checks = await CheckTimes.ReadAsync(o, result, started) }; }
        catch (Exception ex) when (ex is HttpRequestException or JsonException or TaskCanceledException)
        {
            Console.Write($" (no times per check: the audit could not be read: {ex.Message.Split('\n')[0]})");
        }
    results.Add(res);
    Console.WriteLine($" {res.Requests} requests");
}

Console.WriteLine();
Console.WriteLine($"{"scenario",-10}{"requests",10}{"req/s",9}{"errors",9}{"p50",9}{"p90",9}{"p95",9}{"p99",9}{"max",9}  target");
foreach (var r in results)
    Console.WriteLine(string.Create(CultureInfo.InvariantCulture,
        $"{r.Scenario,-10}{r.Requests,10}{r.Throughput,9:F0}{r.ErrorRate,8:P1} {r.P50,8:F1}{r.P90,9:F1}{r.P95,9:F1}{r.P99,9:F1}{r.Max,9:F1}  {r.Verdict}"));
foreach (var r in results.Where(r => r.Minutes.Count > 0))
{
    Console.WriteLine($"{r.Scenario} by minute (p50 / p99 / max, ms):");
    foreach (var m in r.Minutes)
        Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"  {m.Minute,3}  {m.Requests,7}  {m.P50,7:F1} {m.P99,8:F1} {m.Max,8:F1}"));
}
foreach (var r in results.Where(r => r.Parts.Count > 0))
{
    Console.WriteLine($"{r.Scenario}, where the time went (p50 / p99 / mean in the slowest 1% of calls, ms):");
    foreach (var p in r.Parts.Take(6))
        Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"  {p.Name,-24}{p.P50,7:F1} {p.P99,8:F1} {p.InSlowest,8:F1}"));
}
foreach (var r in results.Where(r => r.Checks.Count > 0))
{
    // The SLO is per check; the scenario's own target is for the whole decision, which is stricter.
    Console.WriteLine($"{r.Scenario}, each content check (calls / p50 / p99 / mean in the slowest 1% of calls, ms; target p99 {CheckTimes.TargetMs} ms per check):");
    foreach (var c in r.Checks)
        Console.WriteLine(string.Create(CultureInfo.InvariantCulture,
            $"  {c.Name,-12}{c.Calls,7} {c.P50,8:F1} {c.P99,8:F1} {c.InSlowest,8:F1}  {(c.P99 <= CheckTimes.TargetMs ? "ok" : "over")}{(c.NoVerdict > 0 ? $"  ({c.NoVerdict} without a verdict)" : "")}"));
}
foreach (var r in results.Where(r => r.Requests is > 0 and < 1000))
    Console.WriteLine($"{r.Scenario}: only {r.Requests} samples, so its p99 is close to its slowest call; run longer (--duration) for a p99 you can rely on.");
foreach (var r in results.Where(r => r.Errors.Count > 0))
    Console.WriteLine($"{r.Scenario} errors: {string.Join("; ", r.Errors.OrderByDescending(e => e.Value).Take(5).Select(e => $"{e.Value}x {e.Key}"))}");
Console.WriteLine("Latencies in ms, measured by the client (includes the client's network hop). The gateway's own share is the " +
                  "gateway.enforcement.overhead histogram in the Aspire dashboard (http://localhost:18888, Metrics).");

var file = Path.Combine(o.Output, $"load-{DateTime.UtcNow:yyyyMMdd-HHmmss}.json");
Directory.CreateDirectory(o.Output);
await File.WriteAllTextAsync(file, JsonSerializer.Serialize(new { o.Agent, o.Tool, o.Concurrency, o.Duration, o.Warmup, o.Rate, o.ToolRate, results },
    new JsonSerializerOptions { WriteIndented = true }));
Console.WriteLine($"Results: {Path.GetFullPath(file)}");

var inconclusive = results.Where(r => r.Inconclusive).ToList();
if (inconclusive.Count > 0)
{
    var why = string.Create(CultureInfo.InvariantCulture,
        $"Inconclusive: {string.Join(", ", inconclusive.Select(r => r.Scenario))} missed the p99 target, but the disk was already slow before the load (commits alone p99 {o.DiskP99:F1} ms, over {ScenarioResult.SlowDiskMs} ms). This run says nothing about the gateway's speed; run it again.");
    // On GitHub this shows on the run's page, so a green run can't hide it.
    Console.WriteLine(Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true" ? $"::warning title=Load test inconclusive::{why}" : why);
}
var failed = results.Where(r => !r.Passed && !r.Inconclusive).ToList();
if (failed.Count > 0 || inconclusive.Count == 0)
    Console.WriteLine(failed.Count == 0 ? "All scenarios met their targets." : $"{failed.Count} scenario(s) missed a target: {string.Join(", ", failed.Select(f => f.Scenario))}.");
return failed.Count == 0 ? 0 : 1;

namespace DecisionGateway.LoadTests
{
    internal sealed record Scenario(bool Limited, Func<CancellationToken, Task<CallResult>> Call);

    /// <param name="Stages">The decision's own timings: each check, and the audit write.</param>
    /// <param name="DecisionId">Set when the decision's audit record is read afterwards (the time of each content check).</param>
    internal readonly record struct CallResult(string? Error, IReadOnlyList<StageTrace>? Stages = null, string? DecisionId = null);

    /// <summary>One part of a decision: its own p50 and p99, and its mean in the 1% of calls the client saw as slowest.</summary>
    internal sealed record PartResult(string Name, double P50, double P99, double InSlowest);

    /// <param name="Starts">When each call started, in seconds from the run's start (same order as Latencies).</param>
    /// <param name="Stages">Each call's stage timings, or null when it returned none (same order as Latencies).</param>
    internal sealed record RunResult(List<double> Latencies, List<double> Starts, List<(string Name, float Ms)[]?> Stages, List<string?> Ids, Dictionary<string, int> Errors, TimeSpan Elapsed);

    /// <summary>One content check over a run. <paramref name="NoVerdict"/>: calls where it timed out or failed.</summary>
    internal sealed record CheckResult(string Name, int Calls, double P50, double P99, double InSlowest, int NoVerdict);

    /// <summary>
    /// The time each content check (guardrail provider) took, from the audit records of the measured decisions. Agents
    /// aren't told these times, so this reads the audit as the development admin.
    /// </summary>
    internal static class CheckTimes
    {
        public const double TargetMs = 150;

        public static async Task<List<CheckResult>> ReadAsync(LoadOptions o, RunResult run, DateTimeOffset started)
        {
            using var http = new HttpClient();
            using var form = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials", ["client_id"] = "gateway-admin", ["client_secret"] = "dev-only-gateway-admin-secret"
            });
            using var token = await http.PostAsync($"{o.Sts}/connect/token", form);
            token.EnsureSuccessStatusCode();
            using var tokenJson = JsonDocument.Parse(await token.Content.ReadAsStringAsync());
            http.DefaultRequestHeaders.Authorization = new("Bearer", tokenJson.RootElement.GetProperty("access_token").GetString());

            // Newest first, a page at a time, until every measured decision is found or the run's start is passed. A
            // minute's allowance: the gateway's clock may differ (Docker Desktop).
            var latency = run.Ids.Zip(run.Latencies).Where(x => x.First is not null).ToDictionary(x => x.First!, x => x.Second);
            var from = Uri.EscapeDataString(started.AddMinutes(-1).ToString("O"));
            var rows = new List<(string Check, double Ms, double Latency, bool Verdict)>();
            var found = 0;
            long? before = null;
            do
            {
                using var page = JsonDocument.Parse(await http.GetStringAsync(
                    $"{o.Pdp}/v1/audit/decisions?tool=load.scan&limit=200&from={from}{(before is { } b ? $"&before={b}" : "")}"));
                foreach (var record in page.RootElement.GetProperty("items").EnumerateArray())
                {
                    if (!latency.TryGetValue(record.GetProperty("decisionId").GetString()!, out var ms)) continue;
                    found++;
                    if (!record.TryGetProperty("guardrails", out var checks) || checks.ValueKind != JsonValueKind.Array) continue;
                    foreach (var c in checks.EnumerateArray())
                        rows.Add((c.GetProperty("provider").GetString()!, c.GetProperty("durationMs").GetDouble(), ms,
                            c.TryGetProperty("verdict", out var v) && v.ValueKind == JsonValueKind.String));
                }
                before = page.RootElement.TryGetProperty("next", out var next) && next.ValueKind == JsonValueKind.Number ? next.GetInt64() : null;
            } while (before is not null && found < latency.Count);

            if (found < latency.Count) Console.Write($" ({latency.Count - found} decisions not found in the audit)");
            return rows.GroupBy(r => r.Check).Select(g =>
            {
                var sorted = g.Select(r => r.Ms).Order().ToArray();
                double Q(double q) => sorted[Math.Clamp((int)Math.Ceiling(q * sorted.Length) - 1, 0, sorted.Length - 1)];
                var slowest = g.OrderByDescending(r => r.Latency).Take(Math.Max(1, sorted.Length / 100)).Average(r => r.Ms);
                return new CheckResult(g.Key, sorted.Length, Q(0.50), Q(0.99), slowest, g.Count(r => !r.Verdict));
            }).OrderByDescending(c => c.P99).ToList();
        }
    }

    internal static class Runner
    {
        /// <summary>Closed model: each worker sends its next request when the last one returns (optionally paced to a total rate).</summary>
        public static async Task<RunResult> RunAsync(Func<CancellationToken, Task<CallResult>> call, int workers, TimeSpan duration, double? rate)
        {
            using var stop = new CancellationTokenSource(duration);
            var latencies = new List<double>[workers];
            var starts = new List<double>[workers];
            var stages = new List<(string, float)[]?>[workers];
            var ids = new List<string?>[workers];
            var errors = new Dictionary<string, int>[workers];
            var interval = rate is > 0 ? TimeSpan.FromSeconds(workers / rate.Value) : TimeSpan.Zero;
            var clock = Stopwatch.StartNew();
            await Task.WhenAll(Enumerable.Range(0, workers).Select(w => Task.Run(async () =>
            {
                var mine = latencies[w] = new List<double>(4096);
                var when = starts[w] = new List<double>(4096);
                var mineIds = ids[w] = new List<string?>(4096);
                var parts = stages[w] = new List<(string, float)[]?>(4096);
                var bad = errors[w] = new Dictionary<string, int>();
                var next = clock.Elapsed + interval * ((double)w / workers);   // spread paced workers over one interval
                while (!stop.IsCancellationRequested)
                {
                    if (interval > TimeSpan.Zero)
                    {
                        var wait = next - clock.Elapsed;
                        if (wait > TimeSpan.Zero) { try { await Task.Delay(wait, stop.Token); } catch (OperationCanceledException) { break; } }
                        next += interval;
                    }
                    var started = Stopwatch.GetTimestamp();
                    when.Add(clock.Elapsed.TotalSeconds);
                    CallResult result;
                    try { result = await call(CancellationToken.None); }
                    catch (Exception ex) { result = new(ex.GetType().Name + ": " + ex.Message.Split('\n')[0]); }
                    mine.Add(Stopwatch.GetElapsedTime(started).TotalMilliseconds);
                    // Names interned and times as floats: a soak keeps hundreds of thousands of these.
                    parts.Add(result.Stages is { Count: > 0 } s ? [.. s.Select(x => (string.Intern(x.Stage), (float)x.DurationMs))] : null);
                    mineIds.Add(result.DecisionId);
                    var error = result.Error;
                    if (error is not null) bad[error] = bad.GetValueOrDefault(error) + 1;
                }
            })));
            var all = latencies.SelectMany(l => l).ToList();
            var allStarts = starts.SelectMany(l => l).ToList();
            var allStages = stages.SelectMany(l => l).ToList();
            var errs = errors.SelectMany(e => e).GroupBy(e => e.Key).ToDictionary(g => g.Key, g => g.Sum(e => e.Value));
            return new RunResult(all, allStarts, allStages, ids.SelectMany(l => l).ToList(), errs, clock.Elapsed);
        }
    }

    internal sealed record ScenarioResult(string Scenario, int Requests, double Throughput, double ErrorRate,
        double P50, double P90, double P95, double P99, double Max, double? P99TargetMs, bool Passed, Dictionary<string, int> Errors)
    {
        /// <summary>p50 and p99 per minute of the run, to see drift in a soak (runs of 2 minutes or more).</summary>
        public List<MinuteResult> Minutes { get; init; } = [];

        /// <summary>Where the time went, the largest share of the slowest calls first (scenarios that make a decision).</summary>
        public List<PartResult> Parts { get; init; } = [];

        /// <summary>The time of each content check, from the audit (guardrails scenario).</summary>
        public List<CheckResult> Checks { get; init; } = [];

        public const double MaxErrorRate = 0.01;

        /// <summary>
        /// A decision waits for its audit commit, so when commits alone take longer than the cached decision's whole
        /// target, no gateway could meet it. On GitHub's runners this p99 is under 4 ms, or 58 ms and more (docs/perf).
        /// </summary>
        public const double SlowDiskMs = 25;

        /// <summary>p99 of commits alone, measured before the load (scripts/audit-disk.sh baseline), if known.</summary>
        public double? DiskP99Ms { get; init; }

        /// <summary>
        /// Only the p99 was missed, on a disk that was slow before the load. Errors still fail the run, and so does a
        /// content check over its own target: checks don't write to the disk.
        /// </summary>
        public bool Inconclusive => !Passed && ErrorRate <= MaxErrorRate && DiskP99Ms > SlowDiskMs
                                    && Checks.All(c => c.P99 <= CheckTimes.TargetMs);

        /// <summary>
        /// The decision's checks and audit write, as the gateway timed them, and what is left of the client's time:
        /// network, load balancer, token and proof checks, and for a refusal the risk counter's write.
        /// </summary>
        internal static List<PartResult> PartsOf(IReadOnlyList<double> latencies, IReadOnlyList<(string Name, float Ms)[]?> stages)
        {
            var calls = latencies.Zip(stages).Where(c => c.Second is not null).OrderByDescending(c => c.First).ToArray();
            if (calls.Length == 0) return [];
            var slowest = Math.Max(1, calls.Length / 100);
            PartResult Part(string name, Func<(double Total, (string Name, float Ms)[]? Stages), double> ms)
            {
                var values = calls.Select(c => ms((c.First, c.Second))).ToArray();
                var inSlowest = values.Take(slowest).Average();
                Array.Sort(values);
                double Q(double q) => values[Math.Clamp((int)Math.Ceiling(q * values.Length) - 1, 0, values.Length - 1)];
                return new PartResult(name, Q(0.50), Q(0.99), inSlowest);
            }
            return calls.SelectMany(c => c.Second!.Select(s => s.Name)).Distinct()
                .Select(name => Part(name, c => c.Stages!.Where(s => s.Name == name).Sum(s => s.Ms)))
                .Append(Part("(outside the decision)", c => c.Total - c.Stages!.Sum(s => s.Ms)))
                .OrderByDescending(p => p.InSlowest).ToList();
        }

        public string Verdict => (P99TargetMs, ErrorRate > MaxErrorRate) switch
        {
            (_, true) => "FAIL (errors over 1%)",
            ({ } t, _) when Inconclusive => $"inconclusive (p99 over {t} ms, slow disk)",
            ({ } t, _) when P99 > t => $"FAIL (p99 over {t} ms)",
            ({ } t, _) => $"ok (p99 under {t} ms)",
            _ => "ok (no latency target)"
        };

        public static ScenarioResult From(string name, RunResult run, double? target)
        {
            var sorted = run.Latencies.Order().ToArray();
            double P(double q) => sorted.Length == 0 ? 0 : sorted[Math.Clamp((int)Math.Ceiling(q * sorted.Length) - 1, 0, sorted.Length - 1)];
            var errorCount = run.Errors.Values.Sum();
            var errorRate = sorted.Length == 0 ? 1 : (double)errorCount / sorted.Length;
            var p99 = P(0.99);
            var passed = errorRate <= MaxErrorRate && (target is null || p99 <= target);
            var minutes = run.Elapsed.TotalMinutes < 2 ? [] : run.Starts.Zip(run.Latencies)
                .GroupBy(x => (int)(x.First / 60))
                .OrderBy(g => g.Key)
                .Select(g =>
                {
                    var m = g.Select(x => x.Second).Order().ToArray();
                    double Q(double q) => m[Math.Clamp((int)Math.Ceiling(q * m.Length) - 1, 0, m.Length - 1)];
                    return new MinuteResult(g.Key + 1, m.Length, Q(0.50), Q(0.99), m[^1]);
                }).ToList();
            return new ScenarioResult(name, sorted.Length, sorted.Length / run.Elapsed.TotalSeconds, errorRate,
                P(0.50), P(0.90), P(0.95), p99, sorted.LastOrDefault(), target, passed, run.Errors) { Minutes = minutes, Parts = PartsOf(run.Latencies, run.Stages) };
        }
    }

    internal sealed record MinuteResult(int Minute, int Requests, double P50, double P99, double Max);

    internal sealed class LoadOptions
    {
        public string Sts { get; private set; } = "http://localhost:5100";
        public string Pdp { get; private set; } = "http://localhost:5200";
        public string Proxy { get; private set; } = "http://localhost:5300";
        public string Agent { get; private set; } = "report-bot";
        public string Secret { get; private set; } = "dev-only-report-bot-secret";
        public string Invoice { get; private set; } = "INV-42";
        public string Tool { get; private set; } = "invoices.get";
        /// <summary>The tool has no rate or loop limit (load-bot's load.probe), so tool calls aren't paced.</summary>
        public bool Unlimited { get; private set; }
        public string[] Scenarios { get; private set; } = ["decide", "proxy", "visible"];
        public int Concurrency { get; private set; } = 8;
        public int Duration { get; private set; } = 30;
        public int Warmup { get; private set; } = 5;
        public double? Rate { get; private set; }
        /// <summary>invoices.get (tier 1) allows 300 calls a minute per agent: 5 a second.</summary>
        public const double ToolRateLimit = 5;
        public double ToolRate { get; private set; } = 4;
        /// <summary>
        /// p99 targets in ms. Exit criterion 6 of Phase 1: the gateway adds under 25 ms at p99 with a warm cache; P3.7:
        /// under 75 ms when the relationship check has to ask OpenFGA, and guardrails under 150 ms per provider.
        /// </summary>
        public Dictionary<string, double> Targets { get; private set; } = new() { ["decide"] = 25, ["uncached"] = 75, ["guardrails"] = 150 };
        /// <summary>p99 of commits alone before the load, in ms; null when it wasn't measured.</summary>
        public double? DiskP99 { get; private set; }
        public string Output { get; private set; } = Path.Combine("TestResults", "load");
        public bool Help { get; private set; }

        public const string Usage = """
            Load test for the running gateway (start it with: docker compose up -d --wait).

              --scenarios a,b      decide (one decision), uncached (one decision that asks OpenFGA), proxy (whole HTTP
                                   proxy path), guardrails (a decision whose input guardrails scan text; --load-bot
                                   only), visible (tools/visible). Default: decide, proxy, visible
              --load-bot           act as load-bot and call load.probe, which has no rate or loop limit: tool calls are
                                   not paced, so this measures throughput. Default scenarios: decide,
                                   uncached, guardrails, visible (proxy is report-bot's only)
              --concurrency N      concurrent workers (default 8)
              --duration S         seconds measured per scenario (default 30)
              --warmup S           seconds run first and not counted (default 5)
              --tool-rate R        tool calls a second in decide and proxy (default 4; the rate limit is 5)
              --rate R             cap the rate of scenarios without limits, e.g. visible (default: as fast as the workers go)
              --target s=ms,...    p99 targets; 'none' for none (default decide=25,uncached=75,guardrails=150)
              --disk-p99 MS        p99 of commits alone before the load (scripts/audit-disk.sh baseline). Over 25, a missed
                                   p99 target counts as inconclusive, not as a failure. Empty: not measured
              --agent ID --secret S  agent to act as (default report-bot, its dev-only secret)
              --invoice ID         invoice decide asks about (default INV-42, which report-bot may read)
              --sts/--pdp/--proxy URL  service URLs (defaults: localhost 5100/5200/5300)
              --out DIR            where to write the JSON results (default TestResults/load)

            Exit code: 0 all targets met or inconclusive (slow disk), 1 a target missed or over 1% errors, 2 couldn't start.
            """;

        public static LoadOptions Parse(string[] args)
        {
            var o = new LoadOptions();
            var scenariosGiven = false;
            for (var i = 0; i < args.Length; i++)
            {
                string Next() => i + 1 < args.Length ? args[++i] : throw new ArgumentException($"{args[i]} needs a value");
                switch (args[i])
                {
                    case "--scenarios": scenariosGiven = true; o.Scenarios = Next().Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries); break;
                    case "--concurrency": o.Concurrency = int.Parse(Next(), CultureInfo.InvariantCulture); break;
                    case "--duration": o.Duration = int.Parse(Next(), CultureInfo.InvariantCulture); break;
                    case "--warmup": o.Warmup = int.Parse(Next(), CultureInfo.InvariantCulture); break;
                    case "--tool-rate": o.ToolRate = double.Parse(Next(), CultureInfo.InvariantCulture); break;
                    case "--rate": o.Rate = double.Parse(Next(), CultureInfo.InvariantCulture); break;
                    case "--target":
                        var t = Next();
                        o.Targets = t == "none" ? new() : t.Split(',').Select(p => p.Split('='))
                            .ToDictionary(p => p[0].Trim(), p => double.Parse(p[1], CultureInfo.InvariantCulture));
                        break;
                    case "--disk-p99":
                        var disk = Next();
                        o.DiskP99 = disk.Length == 0 ? null : double.Parse(disk, CultureInfo.InvariantCulture);
                        break;
                    case "--agent": o.Agent = Next(); break;
                    case "--secret": o.Secret = Next(); break;
                    case "--invoice": o.Invoice = Next(); break;
                    case "--load-bot":
                        (o.Agent, o.Secret, o.Tool, o.Unlimited) = ("load-bot", "dev-only-load-bot-secret", "load.probe", true);
                        break;
                    case "--sts": o.Sts = Next().TrimEnd('/'); break;
                    case "--pdp": o.Pdp = Next().TrimEnd('/'); break;
                    case "--proxy": o.Proxy = Next().TrimEnd('/'); break;
                    case "--out": o.Output = Next(); break;
                    case "-h" or "--help": o.Help = true; break;
                    default: throw new ArgumentException($"Unknown option {args[i]}. Use --help.");
                }
            }
            if (o.Concurrency < 1 || o.Duration < 1 || o.Warmup < 0) throw new ArgumentException("concurrency and duration must be at least 1, warmup at least 0");
            if (o.Unlimited && !scenariosGiven) o.Scenarios = ["decide", "uncached", "guardrails", "visible"];
            if (!o.Unlimited && o.Scenarios.Contains("guardrails"))
                throw new ArgumentException("The guardrails scenario calls load.scan, load-bot's tool: add --load-bot.");
            if (o.Unlimited && o.Scenarios.Contains("proxy"))
                throw new ArgumentException("--load-bot: load.probe has no HTTP route, so leave out the proxy scenario (--scenarios decide,uncached,visible).");
            return o;
        }
    }
}
