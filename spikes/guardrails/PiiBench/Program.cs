// P3.0 spike: PII detection with Microsoft Presidio (analyzer + anonymizer containers) called over HTTP.
// Usage: dotnet run -c Release --project spikes/guardrails/PiiBench -- <analyzerUrl> <anonymizerUrl> <pii-corpus.jsonl> [iterations]
using System.Diagnostics;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;

var analyzer = args[0].TrimEnd('/');
var anonymizer = args[1].TrimEnd('/');
var corpusPath = args[2];
var iterations = args.Length > 3 ? int.Parse(args[3]) : 1000;
var MinScore = double.Parse(Environment.GetEnvironmentVariable("PII_MIN_SCORE") ?? "0.4", System.Globalization.CultureInfo.InvariantCulture);   // phone numbers score 0.4 without a context word
string[] Entities = ["EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "IBAN_CODE", "US_SSN", "IP_ADDRESS", "PERSON"];   // the sensitive set a tool would ask for
var http = new HttpClient();
var json = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };

async Task<List<Finding>> Analyze(string text) =>
    (await (await http.PostAsJsonAsync($"{analyzer}/analyze", new { text, language = "en", entities = Entities })).EnsureSuccessStatusCode()
        .Content.ReadFromJsonAsync<List<Finding>>(json))!;

var corpus = File.ReadLines(corpusPath).Where(l => l.Trim().Length > 0).Select(l => JsonSerializer.Deserialize<Sample>(l, json)!).ToList();
int expected = 0, found = 0, cleanTexts = 0, cleanFlagged = 0;
var notes = new List<string>();
foreach (var s in corpus)
{
    var hits = (await Analyze(s.Text)).Where(f => f.Score >= MinScore).ToList();
    var types = hits.Select(h => h.Entity_Type).ToHashSet();
    if (s.Expect.Length == 0)
    {
        cleanTexts++;
        if (hits.Count > 0) { cleanFlagged++; notes.Add($"  FALSE+  {string.Join(",", hits.Select(h => $"{h.Entity_Type}:'{s.Text[h.Start..h.End]}'"))}  in: {s.Text}"); }
        continue;
    }
    foreach (var e in s.Expect)
    {
        expected++;
        if (types.Contains(e)) found++;
        else notes.Add($"  MISSED  {e,-14} in: {s.Text}   (got {string.Join(",", types)})");
    }
    var extra = hits.Where(h => !s.Expect.Contains(h.Entity_Type)).ToList();
    if (extra.Count > 0) notes.Add($"  EXTRA   {string.Join(",", extra.Select(h => $"{h.Entity_Type}:'{s.Text[h.Start..h.End]}'"))}  in: {s.Text}");
}
Console.WriteLine($"Entities: {string.Join(", ", Entities)}");
Console.WriteLine($"Corpus: {corpus.Count} texts; expected entities found {found}/{expected} ({100.0 * found / expected:0}%); clean texts flagged {cleanFlagged}/{cleanTexts} (score >= {MinScore})");
foreach (var n in notes) Console.WriteLine(n);

// Masking example
var sample = "Pay Alice Jones, alice.jones@contoso.com, card 4111 1111 1111 1111, phone +1 425 555 0100.";
var res = await Analyze(sample);
var anonResp = await http.PostAsJsonAsync($"{anonymizer}/anonymize", new { text = sample, analyzer_results = res.Select(r => new { entity_type = r.Entity_Type, start = r.Start, end = r.End, score = r.Score }) });
var anonBody = await anonResp.Content.ReadAsStringAsync();
Console.WriteLine($"\nOriginal: {sample}\nMasked:   {(anonResp.IsSuccessStatusCode ? JsonNode.Parse(anonBody)?["text"] : anonBody)}");

// Latency (sequential, over HTTP to the container)
foreach (var (label, text) in new[] { ("short", sample), ("medium", string.Join(' ', Enumerable.Repeat("Hi team, please refund the order for Bob Smith (bob.smith@fabrikam.com) and call him on +44 20 7946 0958 when done. ", 6))) })
{
    for (var i = 0; i < 30; i++) await Analyze(text);
    var times = new double[iterations / 2];
    for (var i = 0; i < times.Length; i++)
    {
        var t = Stopwatch.GetTimestamp();
        await Analyze(text);
        times[i] = Stopwatch.GetElapsedTime(t).TotalMilliseconds;
    }
    Array.Sort(times);
    Console.WriteLine($"Latency {label,-6} ({text.Length,4} chars): p50 {times[times.Length / 2]:0.0} ms  p99 {times[(int)(times.Length * 0.99)]:0.0} ms");
}

record Finding(string Entity_Type, int Start, int End, double Score);
record Sample(string Text, string[] Expect);
