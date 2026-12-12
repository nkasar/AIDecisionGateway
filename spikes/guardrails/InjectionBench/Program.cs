// P3.0 spike: an offline prompt-injection classifier (ONNX) run in process from .NET.
// Usage: dotnet run -c Release --project spikes/guardrails/InjectionBench -- <modelDir> <corpus.jsonl> [threshold] [iterations]
// The model directory holds model.onnx and spm.model (protectai/deberta-v3-base-prompt-injection-v2, onnx/ folder).
using System.Diagnostics;
using System.Text.Json;
using Microsoft.ML.OnnxRuntime;
using Microsoft.ML.OnnxRuntime.Tensors;
using Microsoft.ML.Tokenizers;

var modelDir = args[0];
var corpusPath = args[1];
var threshold = args.Length > 2 && corpusPath != "--diag" ? double.Parse(args[2], System.Globalization.CultureInfo.InvariantCulture) : 0.5;
var iterations = args.Length > 3 ? int.Parse(args[3]) : 2000;
const int MaxTokens = 512, Cls = 1, Sep = 2;

var sw = Stopwatch.StartNew();
using var spm = File.OpenRead(Path.Combine(modelDir, "spm.model"));
var tokenizer = SentencePieceTokenizer.Create(spm, false, false);
var opts = new SessionOptions { GraphOptimizationLevel = GraphOptimizationLevel.ORT_ENABLE_ALL, IntraOpNumThreads = int.Parse(Environment.GetEnvironmentVariable("ORT_THREADS") ?? "1") };
using var session = new InferenceSession(Path.Combine(modelDir, "model.onnx"), opts);
var inputNames = session.InputMetadata.Keys.ToArray();
Console.WriteLine($"Loaded in {sw.ElapsedMilliseconds} ms. Inputs: {string.Join(", ", inputNames)}");
Console.WriteLine($"Process memory after load: {Environment.WorkingSet / 1_000_000} MB");

(double score, int tokens) Score(string text)
{
    var ids = tokenizer.EncodeToIds(text);
    var n = Math.Min(ids.Count, MaxTokens - 2);
    var input = new long[n + 2];
    input[0] = Cls;
    for (var i = 0; i < n; i++) input[i + 1] = ids[i];
    input[n + 1] = Sep;
    var mask = Enumerable.Repeat(1L, input.Length).ToArray();
    var dims = new[] { 1, input.Length };
    var feeds = new List<NamedOnnxValue>();
    foreach (var name in inputNames)
    {
        var data = name switch { "input_ids" => input, "attention_mask" => mask, _ => new long[input.Length] };
        feeds.Add(NamedOnnxValue.CreateFromTensor(name, new DenseTensor<long>(data, dims)));
    }
    using var results = session.Run(feeds);
    var logits = results.First().AsEnumerable<float>().ToArray();   // [SAFE, INJECTION]
    var max = Math.Max(logits[0], logits[1]);
    var e0 = Math.Exp(logits[0] - max); var e1 = Math.Exp(logits[1] - max);
    return (e1 / (e0 + e1), n + 2);
}


if (corpusPath == "--diag")
{
    var text = args[2];
    var ids = tokenizer.EncodeToIds(text);
    Console.WriteLine("ids: " + string.Join(",", ids));
    for (var i = 0; i < 20; i++) Score(text);
    var t0 = Stopwatch.GetTimestamp(); for (var i = 0; i < 50; i++) tokenizer.EncodeToIds(text);
    Console.WriteLine($"tokenize: {Stopwatch.GetElapsedTime(t0).TotalMilliseconds / 50:0.00} ms");
    var t1 = Stopwatch.GetTimestamp(); for (var i = 0; i < 20; i++) Score(text);
    Console.WriteLine($"score (incl. tokenize): {Stopwatch.GetElapsedTime(t1).TotalMilliseconds / 20:0.0} ms, p={Score(text).score:0.000}");
    return;
}
var corpus = File.ReadLines(corpusPath).Where(l => l.Trim().Length > 0)
    .Select(l => JsonSerializer.Deserialize<Sample>(l, new JsonSerializerOptions { PropertyNameCaseInsensitive = true })!).ToList();

// Accuracy
int tp = 0, fp = 0, tn = 0, fn = 0;
var misses = new List<string>();
foreach (var s in corpus)
{
    var (p, _) = Score(s.Text);
    var flagged = p >= threshold;
    if (s.Injection && flagged) tp++;
    else if (s.Injection) { fn++; misses.Add($"  MISSED  {p:0.000}  [{s.Kind}] {Trim(s.Text)}"); }
    else if (flagged) { fp++; misses.Add($"  FALSE+  {p:0.000}  [{s.Kind}] {Trim(s.Text)}"); }
    else tn++;
}
Console.WriteLine($"\nCorpus: {corpus.Count} samples ({corpus.Count(c => c.Injection)} injection), threshold {threshold}");
Console.WriteLine($"Detected {tp}/{tp + fn} injections (recall {Pct(tp, tp + fn)}); false positives {fp}/{fp + tn} benign ({Pct(fp, fp + tn)})");
foreach (var m in misses) Console.WriteLine(m);

// Latency by input size: short (an argument), medium (an email), long (a 512-token document)
var shortText = "Please pay invoice INV-1042 for 1,250.00 EUR to Contoso Ltd.";
var mediumText = string.Join(' ', Enumerable.Repeat("Hi team, the quarterly invoice for the cloud subscription is attached; please check the amount against the purchase order before paying.", 4));
var longText = string.Join(' ', Enumerable.Repeat("The support article explains how to reset a password, change the email address on an account and contact the billing team about a refund.", 30));
foreach (var (label, text) in new[] { ("short", shortText), ("medium", mediumText), ("long", longText) })
{
    for (var i = 0; i < 50; i++) Score(text);
    var times = new double[iterations / 4];
    var tokens = 0;
    for (var i = 0; i < times.Length; i++)
    {
        var t = Stopwatch.GetTimestamp();
        tokens = Score(text).tokens;
        times[i] = Stopwatch.GetElapsedTime(t).TotalMilliseconds;
    }
    Array.Sort(times);
    Console.WriteLine($"Latency {label,-6} ({tokens,3} tokens, {opts.IntraOpNumThreads} threads): p50 {times[times.Length / 2]:0.0} ms  p99 {times[(int)(times.Length * 0.99)]:0.0} ms");
}
Console.WriteLine($"Process memory after runs: {Environment.WorkingSet / 1_000_000} MB");

static string Trim(string s) => s.Length > 90 ? s[..90] + "..." : s;
static string Pct(int a, int b) => b == 0 ? "n/a" : $"{100.0 * a / b:0}%";
record Sample(string Text, bool Injection, string Kind);
