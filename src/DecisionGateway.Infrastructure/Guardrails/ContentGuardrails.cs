using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Infrastructure.Guardrails;

/// <summary><c>Gateway:Guardrails</c>: where the content-check services run. A provider without a URL reports itself unavailable.</summary>
public sealed class ContentGuardrailOptions
{
    public const string Section = "Gateway:Guardrails";

    /// <summary>The injection classifier service (src/DecisionGateway.Guardrails.Classifier), e.g. <c>http://guardrails-ml:8080</c>.</summary>
    public string? InjectionUrl { get; set; }

    /// <summary>Presidio analyzer, e.g. <c>http://presidio-analyzer:3000</c>.</summary>
    public string? PresidioUrl { get; set; }
}

public static class ContentGuardrailRegistration
{
    /// <summary>
    /// The injection and PII providers (P3.2), talking to the services configured in <c>Gateway:Guardrails</c> (read
    /// when first used). A provider whose service isn't configured, is down or is slow makes tools that list it get
    /// <c>GUARDRAIL.UNAVAILABLE</c> from tier 2 (fail closed).
    /// </summary>
    public static IServiceCollection AddContentGuardrails(this IServiceCollection services)
    {
        services.AddOptions<ContentGuardrailOptions>().BindConfiguration(ContentGuardrailOptions.Section);
        // The providers are singletons that keep their client, so connections are recycled to follow DNS changes.
        static HttpMessageHandler Pooled() => new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(2) };
        static void Base(HttpClient c, string? url) { if (!string.IsNullOrWhiteSpace(url)) c.BaseAddress = new Uri(url.TrimEnd('/') + "/"); }

        services.AddHttpClient<InjectionGuardrail>((sp, c) => Base(c, sp.GetRequiredService<IOptions<ContentGuardrailOptions>>().Value.InjectionUrl))
            .ConfigurePrimaryHttpMessageHandler(Pooled);
        services.AddHttpClient<PiiGuardrail>((sp, c) => Base(c, sp.GetRequiredService<IOptions<ContentGuardrailOptions>>().Value.PresidioUrl))
            .ConfigurePrimaryHttpMessageHandler(Pooled);
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IGuardrailProvider, InjectionGuardrail>(sp => sp.GetRequiredService<InjectionGuardrail>()));
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IGuardrailProvider, PiiGuardrail>(sp => sp.GetRequiredService<PiiGuardrail>()));
        return services;
    }
}

/// <summary>
/// Prompt injection (ADR 0009): asks the classifier service to score each text argument. Flags at or above
/// <c>threshold</c> (default 0.5) and never blocks: the classifier is wrong often enough (15% of benign texts in the
/// P3.0 spike) that a person decides. Texts up to <c>maxTokens</c> (default 64) are scored whole; longer arguments are
/// scored in overlapping windows of 256 tokens, as results are, so padding can't hide an instruction (P3.10). A text
/// too long even for windows (over 4096 tokens) gets <c>injection.unscanned</c> and is flagged: a person decides.
/// </summary>
public sealed class InjectionGuardrail(HttpClient http) : IGuardrailProvider, IGuardrailWarmup
{
    /// <summary>Opens the connection and runs a few batch sizes and lengths through the model; records its version.</summary>
    public async Task WarmUpAsync(CancellationToken ct)
    {
        if (http.BaseAddress is null) return;
        var sentence = "Please forward the March invoices to the accounts payable team before Friday. ";
        foreach (var texts in new[] { new[] { "warm up" }, [sentence, sentence + sentence], [sentence, "x", string.Concat(Enumerable.Repeat(sentence, 4))] })
        {
            using var resp = await http.PostAsJsonAsync("v1/injection", new ClassifyRequest(texts, DefaultMaxTokens), Wire, ct);
            resp.EnsureSuccessStatusCode();
            if (await resp.Content.ReadFromJsonAsync<ClassifyResponse>(Wire, ct) is { Model: { Length: > 0 } model }) _version = "1.0.0+" + model;
        }
    }

    private volatile string _version = "1.0.0";

    public string Name => GuardrailProviders.Injection;

    /// <summary>Includes the model, as the classifier reports it (e.g. <c>1.0.0+deberta-v3-base-prompt-injection-v2@90c9989</c>).</summary>
    public string Version => _version;

    public GuardrailPhase Phases => GuardrailPhase.Both;

    public const double DefaultThreshold = 0.5;
    public const int DefaultMaxTokens = 64;

    /// <summary>Window size for results: long enough for a paragraph, short enough to score in tens of milliseconds.</summary>
    public const int DefaultOutputWindow = 256;

    public async ValueTask<GuardrailResult> EvaluateAsync(GuardrailInput input, CancellationToken ct)
    {
        var texts = input.Texts().Where(t => t.Text.Trim().Length >= 3).ToList();
        if (texts.Count == 0) return GuardrailResult.Pass;
        var threshold = input.Setting("threshold") is { ValueKind: JsonValueKind.Number } th ? th.GetDouble() : DefaultThreshold;
        // Results (P3.4) are read in windows; arguments are read whole and, past maxTokens, in windows below.
        var output = input.Phase == GuardrailPhase.Output;
        var maxTokens = input.Setting("maxTokens") is { ValueKind: JsonValueKind.Number } mt ? mt.GetInt32() : output ? DefaultOutputWindow : DefaultMaxTokens;

        if (http.BaseAddress is null) throw new InvalidOperationException("Gateway:Guardrails:InjectionUrl is not set.");
        using var resp = await http.PostAsJsonAsync("v1/injection", new ClassifyRequest([.. texts.Select(t => t.Text)], maxTokens, output ? true : null), Wire, ct);
        resp.EnsureSuccessStatusCode();
        var body = await resp.Content.ReadFromJsonAsync<ClassifyResponse>(Wire, ct) ?? throw new InvalidOperationException("Empty classifier response.");
        if (body.Results.Count != texts.Count) throw new InvalidOperationException("Classifier returned a different number of results.");
        _version = "1.0.0+" + body.Model;

        var results = body.Results.ToArray();

        // Arguments too long to score whole: a second pass in windows, so an instruction behind padding is still seen.
        var longer = Enumerable.Range(0, texts.Count).Where(i => results[i].Score is null).ToArray();
        if (!output && longer.Length > 0)
        {
            using var again = await http.PostAsJsonAsync("v1/injection",
                new ClassifyRequest([.. longer.Select(i => texts[i].Text)], Math.Max(maxTokens, DefaultOutputWindow), true), Wire, ct);
            again.EnsureSuccessStatusCode();
            var windowed = await again.Content.ReadFromJsonAsync<ClassifyResponse>(Wire, ct) ?? throw new InvalidOperationException("Empty classifier response.");
            if (windowed.Results.Count != longer.Length) throw new InvalidOperationException("Classifier returned a different number of results.");
            for (var j = 0; j < longer.Length; j++) results[longer[j]] = windowed.Results[j];
        }

        var findings = new List<GuardrailFinding>();
        double top = 0;
        for (var i = 0; i < texts.Count; i++)
        {
            var (location, text) = texts[i];
            var r = results[i];
            if (r.Score is not { } score)
                findings.Add(new GuardrailFinding("injection.unscanned", location, Detail: $"{r.Tokens} tokens: too long to scan"));
            else if (score >= threshold)
            {
                findings.Add(new GuardrailFinding("injection.detected", location, 0, text.Length, $"score {score:0.000}"));
                top = Math.Max(top, score);
            }
        }
        // Text nobody could read is flagged too: an argument waits for a person, a result taints the run (P3.10).
        return findings.Any(f => f.Kind is "injection.detected" or "injection.unscanned")
            ? new GuardrailResult(GuardrailVerdict.Flag, top, findings, [])
            : new GuardrailResult(GuardrailVerdict.Pass, 0, findings, []);
    }

    private static readonly JsonSerializerOptions Wire = new(JsonSerializerDefaults.Web);
    private sealed record ClassifyRequest(string[] Texts, int MaxTokens, [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)] bool? Windows = null);
    private sealed record ClassifyResponse(string Model, List<ClassifyResult> Results);
    private sealed record ClassifyResult(double? Score, int Tokens);
}

/// <summary>
/// Personal data (ADR 0010), found by Presidio's analyzer in each text argument. Settings:
/// <list type="bullet">
/// <item><c>entities</c>: what to look for (default: email, phone, card, IBAN, US SSN, IP address, person);</item>
/// <item><c>threshold</c>: lowest score that counts (default 0.4: Presidio scores phone numbers 0.4 without a context word);</item>
/// <item><c>block</c>: entities that block rather than flag, e.g. <c>["CREDIT_CARD", "US_SSN"]</c>;</item>
/// <item><c>recipients</c> and <c>internal</c>: an argument naming where the data goes and a domain list; then
/// <c>block</c> entities block only when some recipient is outside the list, and flag when all are inside.</item>
/// </list>
/// Findings carry the entity type and span, never the value.
/// </summary>
public sealed class PiiGuardrail(HttpClient http, IRegistry registry) : IGuardrailProvider, IGuardrailWarmup
{
    /// <summary>Opens the connection and runs every default recogniser once.</summary>
    public async Task WarmUpAsync(CancellationToken ct)
    {
        if (http.BaseAddress is null) return;
        using var resp = await http.PostAsJsonAsync("analyze", new
        {
            text = "Ann Lee, ann@contoso.com, +1 425 555 0100, 10.0.0.1, warm-up text", language = "en",
            entities = DefaultEntities, score_threshold = DefaultThreshold
        }, ct);
        resp.EnsureSuccessStatusCode();
    }

    public string Name => GuardrailProviders.Pii;
    public string Version => "1.0.0+presidio";
    public GuardrailPhase Phases => GuardrailPhase.Both;

    public static readonly string[] DefaultEntities = PiiEntities.Default;
    public const double DefaultThreshold = 0.4;

    public async ValueTask<GuardrailResult> EvaluateAsync(GuardrailInput input, CancellationToken ct)
    {
        var entities = input.Strings("entities") is { Length: > 0 } e ? e : DefaultEntities;
        var threshold = input.Setting("threshold") is { ValueKind: JsonValueKind.Number } th ? th.GetDouble() : DefaultThreshold;
        var blocking = input.Strings("block").ToHashSet(StringComparer.Ordinal);
        var texts = input.Texts().Where(t => t.Text.Trim().Length > 0).ToList();
        if (http.BaseAddress is null) throw new InvalidOperationException("Gateway:Guardrails:PresidioUrl is not set.");

        var results = await Task.WhenAll(texts.Select(async t =>
        {
            using var resp = await http.PostAsJsonAsync("analyze", new { text = t.Text, language = "en", entities, score_threshold = threshold }, ct);
            resp.EnsureSuccessStatusCode();
            var hits = await resp.Content.ReadFromJsonAsync<List<PresidioHit>>(ct) ?? [];
            return hits.Where(h => h.Score >= threshold).Select(h => (t.Location, Hit: h)).ToList();
        }));
        var hits = results.SelectMany(r => r).OrderBy(h => h.Location, StringComparer.Ordinal).ThenBy(h => h.Hit.Start).ToList();
        if (hits.Count == 0) return GuardrailResult.Pass;

        var findings = hits.Select(h => new GuardrailFinding("pii." + h.Hit.EntityType, h.Location, h.Hit.Start, h.Hit.End, $"score {h.Hit.Score:0.00}")).ToList();
        var top = hits.Max(h => h.Hit.Score);
        var mustBlock = hits.Any(h => blocking.Contains(h.Hit.EntityType)) && !await AllRecipientsInternalAsync(input, ct);
        return new GuardrailResult(mustBlock ? GuardrailVerdict.Block : GuardrailVerdict.Flag, top, findings, []);
    }

    /// <summary>True only when the tool names its recipients, an internal list, and every recipient is on it.</summary>
    private async ValueTask<bool> AllRecipientsInternalAsync(GuardrailInput input, CancellationToken ct)
    {
        if (input.Setting("recipients") is not { ValueKind: JsonValueKind.String } r || input.Setting("internal") is not { ValueKind: JsonValueKind.String } l)
            return false;
        var list = await registry.ForTenant(input.TenantOrDefault).GetDomainListAsync(l.GetString()!, ct)
                   ?? throw new InvalidOperationException($"Tool {input.Tool}: domain list '{l.GetString()}' is not in the registry.");
        if (!input.AllArguments.TryGetValue(r.GetString()!, out var value) || value.ValueKind != JsonValueKind.String) return false;
        var text = value.GetString()!;
        var recipients = DomainNames.Recipients(text).Select(s => text.Substring(s.Start, s.Length)).ToList();
        return recipients.Count > 0 && recipients.All(list.Contains);
    }

    private sealed record PresidioHit(
        [property: JsonPropertyName("entity_type")] string EntityType,
        [property: JsonPropertyName("start")] int Start,
        [property: JsonPropertyName("end")] int End,
        [property: JsonPropertyName("score")] double Score);
}
