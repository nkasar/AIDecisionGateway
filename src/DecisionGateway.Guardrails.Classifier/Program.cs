// Prompt-injection classifier (P3.2, ADR 0009): protectai/deberta-v3-base-prompt-injection-v2 (Apache-2.0) run with
// ONNX Runtime. The decision service's injection guardrail posts the text arguments of a call; this answers with the
// probability that each is an injection. It holds the model (about 0.9 GB), so the decision service doesn't.
//
// POST /v1/injection { "texts": ["..."], "maxTokens": 64 }
//   -> { "model": "deberta-v3-base-prompt-injection-v2@90c9989", "results": [ { "score": 0.98, "tokens": 23 } ] }
// A text longer than maxTokens is not scored ("score": null), unless "windows": true (no longer used by the gateway; the security suite compares with it): then texts
// up to 4096 tokens are scored in overlapping windows of maxTokens and the highest score is returned.
// "sentences": true (what the gateway asks for, P3.10) cuts a longer text into sentences and scores each alone instead: an instruction
// is not diluted by the text around it. "budgetMs" bounds the time that takes: a text not read to its end by then comes
// back with "partial": true and the highest score so far.
using System.Diagnostics;
using DecisionGateway.Guardrails.Classifier;

// The container's health check (the chiseled image has no shell or curl): ready once the model is loaded.
if (args.Contains("--health-probe"))
{
    using var probe = new HttpClient { Timeout = TimeSpan.FromSeconds(3) };
    try { return (await probe.GetAsync("http://127.0.0.1:8080/health")).IsSuccessStatusCode ? 0 : 1; }
    catch (HttpRequestException) { return 1; }
    catch (TaskCanceledException) { return 1; }
}

var builder = WebApplication.CreateBuilder(args);
builder.AddServiceDefaults();
builder.Services.AddSingleton<InjectionModel>();
builder.Services.AddHostedService<KeepWarm>();
var app = builder.Build();

var model = app.Services.GetRequiredService<InjectionModel>(); // load (and warm up) before taking traffic
app.MapDefaultEndpoints();

app.MapPost("/v1/injection", (ClassifyRequest req) =>
{
    if (req.Texts is not { Length: > 0 and <= 64 }) return Results.BadRequest(new { error = "texts: 1 to 64 strings" });
    var maxTokens = Math.Clamp(req.MaxTokens ?? 64, 8, InjectionModel.ModelMaxTokens);
    var started = Stopwatch.GetTimestamp();
    bool OutOfTime() => req.BudgetMs is { } ms && Stopwatch.GetElapsedTime(started).TotalMilliseconds >= ms;
    var results = req.Texts.Select(t =>
    {
        if (req.Sentences == true)
        {
            var s = model.ScoreSentences(t ?? "", maxTokens, OutOfTime);
            return new ClassifyResult(s.Score, s.Tokens, s.Partial);
        }
        var r = model.Score(t ?? "", maxTokens, req.Windows == true);
        return new ClassifyResult(r.Score, r.Tokens);
    }).ToArray();
    return Results.Ok(new ClassifyResponse(model.Name, results));
});

await app.RunAsync();
return 0;

internal sealed record ClassifyRequest(string?[]? Texts, int? MaxTokens, bool? Windows, bool? Sentences = null, int? BudgetMs = null);
internal sealed record ClassifyResponse(string Model, ClassifyResult[] Results);
internal sealed record ClassifyResult(double? Score, int Tokens, bool Partial = false);

/// <summary>
/// Scores a short text every <c>Classifier:KeepWarmSeconds</c> (default 20; 0 turns it off). After a few idle minutes
/// the first call took over 300 ms (the host had paged the model out), so the gateway's first decision timed out.
/// </summary>
internal sealed class KeepWarm(InjectionModel model, IConfiguration config) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        var seconds = config.GetValue("Classifier:KeepWarmSeconds", 20);
        if (seconds <= 0) return;
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(seconds));
        while (await timer.WaitForNextTickAsync(ct)) model.Score("Please forward the March invoices to accounts payable.", 64);
    }
}

