using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Options;

namespace DecisionGateway.A2aProxy;

public enum CardStatus { Verified, Mismatch, Unpinned, Unreachable, Invalid }

/// <summary>One registered agent's card as its server publishes it right now.</summary>
/// <param name="Endpoint">Where messages go: the card's <c>url</c>, on the configured server's origin.</param>
public sealed record CardEntry(AgentDescriptor Agent, CardStatus Status, string? CurrentPin, JsonObject? Card, Uri? Endpoint, string? Error)
{
    public bool Reachable => Status == CardStatus.Verified;

    /// <summary>Whether the card says the agent offers <c>message/stream</c> (<c>capabilities.streaming</c>).</summary>
    public bool Streams => (Card?["capabilities"] as JsonObject)?["streaming"] is JsonValue v && v.GetValueKind() == JsonValueKind.True;
}

/// <summary>
/// Reads each A2A agent's card (<c>/.well-known/agent-card.json</c> on its configured server) and checks it against the
/// pin in the registry, as the MCP proxy does for tool descriptions. A changed card (another description, a new skill: what
/// the asking agent's model reads) takes the agent offline until someone reviews it and updates the pin. The card's
/// <c>url</c> must stay on the configured server, so a card can't send the proxy anywhere else.
/// </summary>
public sealed class AgentCards(IRegistry registry, IRegistryChangeFeed feed, IHttpClientFactory http, IOptions<A2aProxyOptions> options,
    TimeProvider clock, ILogger<AgentCards> logger)
{
    public const string CardPath = "/.well-known/agent-card.json";
    public const string HttpClientName = "a2a-cards";
    private const int MaxCardBytes = 64 * 1024;

    private readonly ConcurrentDictionary<(string Tenant, string Agent), (CardEntry Entry, DateTimeOffset At, string Revision)> _cache = new();

    /// <summary>The agent, approved and reachable through A2A in this tenant, with its card checked; null when there is no such agent.</summary>
    public async Task<CardEntry?> GetAsync(string tenant, string agentId, CancellationToken ct)
    {
        var ttl = TimeSpan.FromSeconds(options.Value.CardSeconds);
        if (_cache.TryGetValue((tenant, agentId), out var c) && clock.GetUtcNow() - c.At < ttl && c.Revision == feed.Revision) return c.Entry;
        var revision = feed.Revision;
        var agent = await registry.ForTenant(tenant).GetAgentAsync(agentId, ct);
        if (agent is not { A2a: not null, Status: LifecycleStatus.Approved }) return null;
        var entry = await CheckAsync(agent, ct);
        if (entry.Status is CardStatus.Mismatch or CardStatus.Unpinned or CardStatus.Invalid)
            logger.LogWarning("Not sending to {Agent}: card is {Status} (current pin {Pin}) {Error}", agent.Id, entry.Status, entry.CurrentPin, entry.Error);
        _cache[(tenant, agentId)] = (entry, clock.GetUtcNow(), revision);
        return entry;
    }

    /// <summary>Every approved A2A agent of a tenant, cards checked (the operator view).</summary>
    public async Task<IReadOnlyList<CardEntry>> ListAsync(string tenant, CancellationToken ct)
    {
        var agents = await registry.ForTenant(tenant).ListAgentsAsync(ct);
        var entries = new List<CardEntry>();
        foreach (var a in agents.Where(a => a is { A2a: not null, Status: LifecycleStatus.Approved }).OrderBy(a => a.Id, StringComparer.Ordinal))
            if (await GetAsync(tenant, a.Id, ct) is { } e) entries.Add(e);
        return entries;
    }

    private async Task<CardEntry> CheckAsync(AgentDescriptor agent, CancellationToken ct)
    {
        var server = agent.A2a!.Server;
        if (!options.Value.Servers.TryGetValue(server, out var baseUrl) || !Uri.TryCreate(baseUrl, UriKind.Absolute, out var origin))
            return new(agent, CardStatus.Unreachable, null, null, null, $"A2aProxy:Servers:{server} is not configured.");
        byte[] body;
        try
        {
            using var resp = await http.CreateClient(HttpClientName).GetAsync(new Uri(origin, CardPath), HttpCompletionOption.ResponseHeadersRead, ct);
            if (!resp.IsSuccessStatusCode) return new(agent, CardStatus.Unreachable, null, null, null, $"{server} answered {(int)resp.StatusCode}.");
            if (resp.Content.Headers.ContentLength > MaxCardBytes) return new(agent, CardStatus.Invalid, null, null, null, "The card is too large.");
            body = await ReadAsync(await resp.Content.ReadAsStreamAsync(ct), ct) ?? [];
            if (body.Length == 0) return new(agent, CardStatus.Invalid, null, null, null, "The card is empty or too large.");
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            return new(agent, CardStatus.Unreachable, null, null, null, ex.Message);
        }
        return Verify(agent, body, origin);
    }

    internal static CardEntry Verify(AgentDescriptor agent, byte[] body, Uri origin)
    {
        JsonObject card;
        try { card = JsonNode.Parse(body) as JsonObject ?? throw new JsonException(); }
        catch (JsonException) { return new(agent, CardStatus.Invalid, null, null, null, "The card is not a JSON object."); }
        var pin = Pin(card);
        var status = agent.A2a!.Pin is null ? CardStatus.Unpinned
            : CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(pin), Encoding.ASCII.GetBytes(agent.A2a.Pin)) ? CardStatus.Verified
            : CardStatus.Mismatch;
        if (card["url"] is not JsonValue v || v.GetValueKind() != JsonValueKind.String || !Uri.TryCreate((string?)v, UriKind.Absolute, out var endpoint))
            return new(agent, CardStatus.Invalid, pin, card, null, "The card has no absolute url.");
        // A pinned card still can't point the proxy at another host (cloud metadata, an internal service).
        if (!SameOrigin(endpoint, origin))
            return new(agent, CardStatus.Invalid, pin, card, null, $"The card's url {endpoint.GetLeftPart(UriPartial.Authority)} is not on {origin.GetLeftPart(UriPartial.Authority)}.");
        return new(agent, status, pin, card, endpoint, null);
    }

    private static bool SameOrigin(Uri a, Uri b) =>
        a.Scheme is "http" or "https" && a.Scheme == b.Scheme && string.Equals(a.IdnHost, b.IdnHost, StringComparison.OrdinalIgnoreCase) && a.Port == b.Port
        && string.IsNullOrEmpty(a.UserInfo);

    /// <summary>sha256 over the whole card as canonical JSON (object keys sorted, no white space): any change changes it.</summary>
    public static string Pin(JsonNode card)
    {
        var buffer = new MemoryStream();
        using (var w = new Utf8JsonWriter(buffer)) Canonical(card, w);
        return "sha256:" + Convert.ToHexStringLower(SHA256.HashData(buffer.ToArray()));
    }

    private static void Canonical(JsonNode? node, Utf8JsonWriter w)
    {
        switch (node)
        {
            case null: w.WriteNullValue(); break;
            case JsonObject o:
                w.WriteStartObject();
                foreach (var (k, v) in o.OrderBy(p => p.Key, StringComparer.Ordinal)) { w.WritePropertyName(k); Canonical(v, w); }
                w.WriteEndObject();
                break;
            case JsonArray a:
                w.WriteStartArray();
                foreach (var v in a) Canonical(v, w);
                w.WriteEndArray();
                break;
            default: node.WriteTo(w); break;
        }
    }

    private static async Task<byte[]?> ReadAsync(Stream stream, CancellationToken ct)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[8192];
        int n;
        while ((n = await stream.ReadAsync(chunk, ct)) > 0)
        {
            if (buffer.Length + n > MaxCardBytes) return null;
            buffer.Write(chunk, 0, n);
        }
        return buffer.ToArray();
    }
}
