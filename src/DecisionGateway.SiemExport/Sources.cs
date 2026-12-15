using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.Options;

namespace DecisionGateway.SiemExport;

/// <summary>One record of a log and its position in it (audit sequence, or event revision).</summary>
public sealed record SourceRecord(long Position, JsonElement Data);

/// <summary>A log the exporter reads in the order it was written.</summary>
public interface ISiemSource
{
    /// <summary>The stream name the SIEM sees: <c>decisions</c>, <c>approvals</c> or <c>registry</c>.</summary>
    string Stream { get; }
    Task<IReadOnlyList<SourceRecord>> ReadAsync(long after, int limit, CancellationToken ct);
}

/// <summary>Client-credentials tokens from the Gateway STS, one per audience, cached until a minute before they expire.</summary>
public sealed class ServiceTokens(IHttpClientFactory http, IOptions<SiemExportOptions> options, TimeProvider clock)
{
    public const string HttpClientName = "sts";
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Dictionary<string, (string Token, DateTimeOffset Until)> _cache = [];

    private sealed record TokenResponse(string access_token, int expires_in);

    public void Invalidate(string audience) { lock (_cache) _cache.Remove(audience); }

    public async Task<string> GetAsync(string audience, string scope, CancellationToken ct)
    {
        lock (_cache) if (_cache.TryGetValue(audience, out var c) && c.Until > clock.GetUtcNow()) return c.Token;
        await _gate.WaitAsync(ct);
        try
        {
            lock (_cache) if (_cache.TryGetValue(audience, out var again) && again.Until > clock.GetUtcNow()) return again.Token;
            var o = options.Value;
            using var resp = await http.CreateClient(HttpClientName).PostAsync(o.TokenUrl, new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials", ["client_id"] = o.ClientId, ["client_secret"] = o.ClientSecret,
                ["audience"] = audience, ["scope"] = scope
            }), ct);
            if (!resp.IsSuccessStatusCode)
                throw new HttpRequestException($"The STS refused a token for {audience} ({(int)resp.StatusCode}).");
            var token = (await resp.Content.ReadFromJsonAsync<TokenResponse>(ct))!;
            var life = TimeSpan.FromSeconds(token.expires_in);
            lock (_cache) _cache[audience] = (token.access_token, clock.GetUtcNow() + (life > TimeSpan.FromMinutes(2) ? life - TimeSpan.FromMinutes(1) : life / 2));
            return token.access_token;
        }
        finally { _gate.Release(); }
    }
}

/// <summary>
/// A gateway log over HTTP: <c>GET {url}?after=N&amp;limit=M</c>, oldest first, with the records either as the body
/// (approvals, registry: <c>order=asc</c>) or as <c>records</c> (the decision audit feed).
/// </summary>
public sealed class HttpSiemSource(string stream, string url, string audience, string scope, string positionProperty,
    HttpClient http, ServiceTokens tokens) : ISiemSource
{
    public string Stream => stream;

    public async Task<IReadOnlyList<SourceRecord>> ReadAsync(long after, int limit, CancellationToken ct)
    {
        for (var attempt = 0; ; attempt++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, $"{url}{(url.Contains('?') ? '&' : '?')}after={after}&limit={limit}");
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await tokens.GetAsync(audience, scope, ct));
            using var resp = await http.SendAsync(req, ct);
            if (resp.StatusCode == System.Net.HttpStatusCode.Unauthorized && attempt == 0) { tokens.Invalidate(audience); continue; }
            if (!resp.IsSuccessStatusCode) throw new HttpRequestException($"{stream}: {url} answered {(int)resp.StatusCode}.");
            using var doc = await JsonDocument.ParseAsync(await resp.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
            var items = doc.RootElement.ValueKind == JsonValueKind.Array ? doc.RootElement : doc.RootElement.GetProperty("records");
            var list = new List<SourceRecord>(items.GetArrayLength());
            foreach (var item in items.EnumerateArray())
                list.Add(new SourceRecord(item.GetProperty(positionProperty).GetInt64(), item.Clone()));
            return list;
        }
    }
}
