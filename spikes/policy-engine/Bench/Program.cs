// P2.0 spike: the same decisions through Cedar in-process (WASM), a Cedar HTTP sidecar and OPA.
//   dotnet run -c Release --project spikes/policy-engine/Bench -- <policies dir> [cedarSidecarUrl] [opaUrl]
using System.Diagnostics;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using DecisionGateway.Abstractions;
using DecisionGateway.Policy;

var dir = args.ElementAtOrDefault(0) ?? "policies";
var sidecar = args.ElementAtOrDefault(1);
var opa = args.ElementAtOrDefault(2);
const int Warmup = 2_000, Runs = 20_000;

var requests = new List<PolicyRequest>();
foreach (var (autonomy, maxClass) in new[] { ("delegated", 2L), ("autonomous", 1L) })
foreach (var (tier, effect, cls) in new[] { (1L, "none", 1L), (2L, "reversible", 2L), (3L, "irreversible", 3L) })
foreach (var hours in new[] { true, false })
    requests.Add(new PolicyRequest(
        new PolicyEntity("Agent", "agent-" + autonomy, new JsonObject { ["autonomy"] = autonomy, ["riskTier"] = 3, ["owner"] = "team", ["maxClassification"] = maxClass }),
        PolicyRequest.InvokeAction,
        new PolicyEntity("Tool", $"tool-{tier}", new JsonObject { ["riskTier"] = tier, ["sideEffect"] = effect, ["owner"] = "team", ["classification"] = cls }),
        new JsonObject { ["tenant"] = "contoso", ["delegated"] = autonomy == "delegated", ["user"] = "user:alice", ["hour"] = hours ? 10 : 22, ["weekday"] = 3, ["withinBusinessHours"] = hours }));

var startup = Stopwatch.StartNew();
using var wasm = new CedarWasm();
var compiled = startup.Elapsed.TotalMilliseconds;
var (set, load) = wasm.Load(PolicyBundle.FromDirectory(dir));
Console.WriteLine($"WASM module compiled in {compiled:F0} ms; bundle loaded and validated in {startup.Elapsed.TotalMilliseconds - compiled:F0} ms");
if (set is null) { Console.WriteLine(string.Join("\n", load.Errors)); return 1; }

if (args.Contains("--concurrency"))
{
    var errors = new System.Collections.Concurrent.ConcurrentBag<string>();
    Parallel.For(0, 4000, new ParallelOptions { MaxDegreeOfParallelism = 16 }, i =>
    {
        try { set.Evaluate(requests[i % requests.Count]); }
        catch (Exception ex) { errors.Add(ex.GetType().Name + ": " + ex.Message.Split('\n')[0]); }
    });
    Console.WriteLine($"{errors.Count} errors");
    foreach (var e in errors.Distinct().Take(5)) Console.WriteLine(e);
    return 0;
}

Console.WriteLine($"{requests.Count} distinct requests, {Runs:N0} timed decisions each engine (after {Warmup:N0} warm-up)\n");
Console.WriteLine($"{"engine",-28}{"p50 ms",10}{"p99 ms",10}{"max ms",10}{"per sec (8 threads)",22}");

Report("Cedar in-process (WASM)", i => { set.Evaluate(requests[i % requests.Count]); return Task.CompletedTask; });

using var http = new HttpClient();
if (sidecar is not null)
    Report("Cedar sidecar (HTTP)", async i =>
    {
        var r = requests[i % requests.Count];
        using var res = await http.PostAsJsonAsync(sidecar + "/authorize", new
        {
            principal = new { type = r.Principal.Type, id = r.Principal.Id, attrs = r.Principal.Attrs },
            action = r.Action,
            resource = new { type = r.Resource.Type, id = r.Resource.Id, attrs = r.Resource.Attrs },
            context = r.Context
        });
        await res.Content.ReadAsByteArrayAsync();
    });
if (opa is not null)
    Report("OPA sidecar (HTTP)", async i =>
    {
        var r = requests[i % requests.Count];
        using var res = await http.PostAsJsonAsync(opa + "/v1/data/gateway/decision", new
        {
            input = new { principal = new { attrs = r.Principal.Attrs }, resource = new { attrs = r.Resource.Attrs }, context = r.Context }
        });
        await res.Content.ReadAsByteArrayAsync();
    });

// Agreement check: Cedar's answer for each request.
Console.WriteLine();
foreach (var r in requests)
{
    var res = set.Evaluate(r);
    Console.WriteLine($"{r.Principal.Id,-18}{r.Resource.Id,-8}hours={r.Context["withinBusinessHours"],-6}{(res.Allowed ? "allow" : "deny: " + string.Join(",", res.Determining.Select(p => p.Id)))}");
}
return 0;

void Report(string name, Func<int, Task> call)
{
    for (var i = 0; i < Warmup; i++) call(i).GetAwaiter().GetResult();
    var times = new double[Runs];
    for (var i = 0; i < Runs; i++)
    {
        var t = Stopwatch.GetTimestamp();
        call(i).GetAwaiter().GetResult();
        times[i] = Stopwatch.GetElapsedTime(t).TotalMilliseconds;
    }
    Array.Sort(times);
    var sw = Stopwatch.StartNew();
    Parallel.For(0, Runs, new ParallelOptions { MaxDegreeOfParallelism = 8 }, i => call(i).GetAwaiter().GetResult());
    var perSec = Runs / sw.Elapsed.TotalSeconds;
    Console.WriteLine($"{name,-28}{times[Runs / 2],10:F3}{times[(int)(Runs * 0.99)],10:F3}{times[^1],10:F2}{perSec,22:N0}");
}
