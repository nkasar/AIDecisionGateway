// Load test for the running gateway (docker compose). It acts as a real agent would: the SDK gets a DPoP-bound token
// from the STS and signs a proof for every request. Each scenario runs with N concurrent workers for a while after a
// warm-up, and the run fails (exit code 1) when a p99 target is missed or more than 1% of requests fail.
//
// It stays under the gateway's own protections rather than switching them off: tool calls by one agent are paced
// under the tool's rate limit (invoices.get, tier 1: 300 a minute) and never repeat the same arguments (loop
// detection), and the test waits a minute between rate-limited scenarios so their windows don't overlap. So it
// measures latency at a realistic per-agent load, not the gateway's maximum throughput.
//
//   dotnet run -c Release --project tests/DecisionGateway.LoadTests -- --scenarios decide,visible --duration 60
//
// DEVELOPMENT ONLY: uses the throwaway report-bot secret from src/DecisionGateway.Sts/appsettings.Development.json.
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

var scenarios = new Dictionary<string, Scenario>
{
    // One decision, permitted: what every enforcement point asks before a call. The extra argument makes each call
    // unique; invoices.get has no argument rules, so it changes nothing else.
    ["decide"] = new(Limited: true, async ct =>
    {
        var d = await gateway.Decisions.DecideAsync(new DecisionRequest
        {
            Tool = "invoices.get",
            Arguments = new() { ["invoiceId"] = JsonSerializer.SerializeToElement(o.Invoice), ["loadRequest"] = JsonSerializer.SerializeToElement(Next()) }
        }, ct);
        return d.Decision == DecisionOutcome.Permit ? null : $"{d.Decision} {d.Reasons.FirstOrDefault()?.Code}";
    }),
    // The HTTP proxy's enforcement path: token and proof check, decision, refusal. Each call reads a different
    // invoice report-bot may not see (the route is the only argument), so the relationship check answers 403 and
    // the tool is not called.
    ["proxy"] = new(Limited: true, async ct =>
    {
        using var resp = await gateway.Http.GetAsync($"tools/invoices/LOAD-{Next()}", ct);
        return (int)resp.StatusCode == 403 ? null : $"HTTP {(int)resp.StatusCode}";
    }),
    // The tools an agent may see (asked once per agent turn). Not a tool call, so no limits apply.
    ["visible"] = new(Limited: false, async ct =>
    {
        var tools = await gateway.Decisions.VisibleToolsAsync(ct);
        return tools.Contains("invoices.get") ? null : "invoices.get not visible";
    })
};

foreach (var name in o.Scenarios)
    if (!scenarios.ContainsKey(name)) { Console.Error.WriteLine($"Unknown scenario '{name}'. Known: {string.Join(", ", scenarios.Keys)}"); return 2; }

// Fail fast with a clear message when the stack isn't up or the agent can't get a token.
try
{
    var first = await scenarios[o.Scenarios[0]].Call(CancellationToken.None);
    if (first is not null) { Console.Error.WriteLine($"The first {o.Scenarios[0]} request failed: {first}"); return 2; }
}
catch (Exception ex) when (ex is HttpRequestException or DecisionGatewayException)
{
    Console.Error.WriteLine($"Can't reach the gateway as {o.Agent}: {ex.Message}\nStart it with: docker compose up -d --wait");
    return 2;
}
Console.WriteLine($"Agent {o.Agent} (DPoP-bound: {Dpop.ThumbprintOf(await gateway.Tokens.GetTokenAsync()) is not null}), " +
                  $"{o.Concurrency} workers, {o.Warmup}s warm-up, {o.Duration}s measured per scenario; " +
                  $"tool calls at most {o.ToolRate} a second (limit: {LoadOptions.ToolRateLimit} a second)");
if (o.ToolRate > LoadOptions.ToolRateLimit * 0.9)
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
    var result = await Runner.RunAsync(scenario.Call, o.Concurrency, TimeSpan.FromSeconds(o.Duration), rate);
    var res = ScenarioResult.From(name, result, o.Targets.TryGetValue(name, out var target) ? target : null);
    results.Add(res);
    Console.WriteLine($" {res.Requests} requests");
}

Console.WriteLine();
Console.WriteLine($"{"scenario",-10}{"requests",10}{"req/s",9}{"errors",9}{"p50",9}{"p90",9}{"p95",9}{"p99",9}{"max",9}  target");
foreach (var r in results)
    Console.WriteLine(string.Create(CultureInfo.InvariantCulture,
        $"{r.Scenario,-10}{r.Requests,10}{r.Throughput,9:F0}{r.ErrorRate,8:P1} {r.P50,8:F1}{r.P90,9:F1}{r.P95,9:F1}{r.P99,9:F1}{r.Max,9:F1}  {r.Verdict}"));
foreach (var r in results.Where(r => r.Requests is > 0 and < 1000))
    Console.WriteLine($"{r.Scenario}: only {r.Requests} samples, so its p99 is close to its slowest call; run longer (--duration) for a p99 you can rely on.");
foreach (var r in results.Where(r => r.Errors.Count > 0))
    Console.WriteLine($"{r.Scenario} errors: {string.Join("; ", r.Errors.OrderByDescending(e => e.Value).Take(5).Select(e => $"{e.Value}x {e.Key}"))}");
Console.WriteLine("Latencies in ms, measured by the client (includes the client's network hop). The gateway's own share is the " +
                  "gateway.enforcement.overhead histogram in the Aspire dashboard (http://localhost:18888, Metrics).");

var file = Path.Combine(o.Output, $"load-{DateTime.UtcNow:yyyyMMdd-HHmmss}.json");
Directory.CreateDirectory(o.Output);
await File.WriteAllTextAsync(file, JsonSerializer.Serialize(new { o.Agent, o.Concurrency, o.Duration, o.Warmup, o.Rate, o.ToolRate, results },
    new JsonSerializerOptions { WriteIndented = true }));
Console.WriteLine($"Results: {Path.GetFullPath(file)}");

var failed = results.Where(r => !r.Passed).ToList();
Console.WriteLine(failed.Count == 0 ? "All scenarios met their targets." : $"{failed.Count} scenario(s) missed a target: {string.Join(", ", failed.Select(f => f.Scenario))}.");
return failed.Count == 0 ? 0 : 1;

namespace DecisionGateway.LoadTests
{
    internal sealed record Scenario(bool Limited, Func<CancellationToken, Task<string?>> Call);

    internal sealed record RunResult(List<double> Latencies, Dictionary<string, int> Errors, TimeSpan Elapsed);

    internal static class Runner
    {
        /// <summary>Closed model: each worker sends its next request when the last one returns (optionally paced to a total rate).</summary>
        public static async Task<RunResult> RunAsync(Func<CancellationToken, Task<string?>> call, int workers, TimeSpan duration, double? rate)
        {
            using var stop = new CancellationTokenSource(duration);
            var latencies = new List<double>[workers];
            var errors = new Dictionary<string, int>[workers];
            var interval = rate is > 0 ? TimeSpan.FromSeconds(workers / rate.Value) : TimeSpan.Zero;
            var clock = Stopwatch.StartNew();
            await Task.WhenAll(Enumerable.Range(0, workers).Select(w => Task.Run(async () =>
            {
                var mine = latencies[w] = new List<double>(4096);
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
                    string? error;
                    try { error = await call(CancellationToken.None); }
                    catch (Exception ex) { error = ex.GetType().Name + ": " + ex.Message.Split('\n')[0]; }
                    mine.Add(Stopwatch.GetElapsedTime(started).TotalMilliseconds);
                    if (error is not null) bad[error] = bad.GetValueOrDefault(error) + 1;
                }
            })));
            var all = latencies.SelectMany(l => l).ToList();
            var errs = errors.SelectMany(e => e).GroupBy(e => e.Key).ToDictionary(g => g.Key, g => g.Sum(e => e.Value));
            return new RunResult(all, errs, clock.Elapsed);
        }
    }

    internal sealed record ScenarioResult(string Scenario, int Requests, double Throughput, double ErrorRate,
        double P50, double P90, double P95, double P99, double Max, double? P99TargetMs, bool Passed, Dictionary<string, int> Errors)
    {
        public const double MaxErrorRate = 0.01;

        public string Verdict => (P99TargetMs, ErrorRate > MaxErrorRate) switch
        {
            (_, true) => "FAIL (errors over 1%)",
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
            return new ScenarioResult(name, sorted.Length, sorted.Length / run.Elapsed.TotalSeconds, errorRate,
                P(0.50), P(0.90), P(0.95), p99, sorted.LastOrDefault(), target, passed, run.Errors);
        }
    }

    internal sealed class LoadOptions
    {
        public string Sts { get; private set; } = "http://localhost:5100";
        public string Pdp { get; private set; } = "http://localhost:5200";
        public string Proxy { get; private set; } = "http://localhost:5300";
        public string Agent { get; private set; } = "report-bot";
        public string Secret { get; private set; } = "dev-only-report-bot-secret";
        public string Invoice { get; private set; } = "INV-42";
        public string[] Scenarios { get; private set; } = ["decide", "proxy", "visible"];
        public int Concurrency { get; private set; } = 8;
        public int Duration { get; private set; } = 30;
        public int Warmup { get; private set; } = 5;
        public double? Rate { get; private set; }
        /// <summary>invoices.get (tier 1) allows 300 calls a minute per agent: 5 a second.</summary>
        public const double ToolRateLimit = 5;
        public double ToolRate { get; private set; } = 4;
        /// <summary>p99 targets in ms. Exit criterion 6 of Phase 1: the gateway adds under 25 ms at p99 with a warm cache.</summary>
        public Dictionary<string, double> Targets { get; private set; } = new() { ["decide"] = 25 };
        public string Output { get; private set; } = Path.Combine("TestResults", "load");
        public bool Help { get; private set; }

        public const string Usage = """
            Load test for the running gateway (start it with: docker compose up -d --wait).

              --scenarios a,b      decide (one decision), proxy (whole HTTP proxy path), visible (tools/visible). Default: all three
              --concurrency N      concurrent workers (default 8)
              --duration S         seconds measured per scenario (default 30)
              --warmup S           seconds run first and not counted (default 5)
              --tool-rate R        tool calls a second in decide and proxy (default 4; the rate limit is 5)
              --rate R             cap the rate of scenarios without limits, e.g. visible (default: as fast as the workers go)
              --target s=ms,...    p99 targets; 'none' for none (default decide=25)
              --agent ID --secret S  agent to act as (default report-bot, its dev-only secret)
              --invoice ID         invoice decide asks about (default INV-42, which report-bot may read)
              --sts/--pdp/--proxy URL  service URLs (defaults: localhost 5100/5200/5300)
              --out DIR            where to write the JSON results (default TestResults/load)

            Exit code: 0 all targets met, 1 a target missed or over 1% errors, 2 couldn't start.
            """;

        public static LoadOptions Parse(string[] args)
        {
            var o = new LoadOptions();
            for (var i = 0; i < args.Length; i++)
            {
                string Next() => i + 1 < args.Length ? args[++i] : throw new ArgumentException($"{args[i]} needs a value");
                switch (args[i])
                {
                    case "--scenarios": o.Scenarios = Next().Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries); break;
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
                    case "--agent": o.Agent = Next(); break;
                    case "--secret": o.Secret = Next(); break;
                    case "--invoice": o.Invoice = Next(); break;
                    case "--sts": o.Sts = Next().TrimEnd('/'); break;
                    case "--pdp": o.Pdp = Next().TrimEnd('/'); break;
                    case "--proxy": o.Proxy = Next().TrimEnd('/'); break;
                    case "--out": o.Output = Next(); break;
                    case "-h" or "--help": o.Help = true; break;
                    default: throw new ArgumentException($"Unknown option {args[i]}. Use --help.");
                }
            }
            if (o.Concurrency < 1 || o.Duration < 1 || o.Warmup < 0) throw new ArgumentException("concurrency and duration must be at least 1, warmup at least 0");
            return o;
        }
    }
}
