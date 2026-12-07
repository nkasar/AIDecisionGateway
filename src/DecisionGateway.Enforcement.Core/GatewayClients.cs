using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Enforcement.Core;

public sealed class GatewayUnavailableException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>The agent's token was refused by the decision service (missing, expired, wrong audience).</summary>
public sealed class AgentUnauthorizedException() : Exception("The agent token was not accepted by the decision service.");

internal sealed record TokenResponse(string access_token, int expires_in);

/// <summary>Client-credentials token for this enforcement point, cached until shortly before it expires.</summary>
public sealed class PepTokenProvider(IHttpClientFactory httpFactory, IOptions<EnforcementOptions> options, TimeProvider clock)
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private (string Token, DateTimeOffset Expires)? _cached;

    public async Task<string> GetAsync(CancellationToken ct)
    {
        if (_cached is { } c && c.Expires > clock.GetUtcNow()) return c.Token;
        await _gate.WaitAsync(ct);
        try
        {
            if (_cached is { } again && again.Expires > clock.GetUtcNow()) return again.Token;
            var o = options.Value;
            var form = new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials", ["client_id"] = o.ClientId,
                ["client_secret"] = o.ClientSecret, ["scope"] = o.PepScope
            };
            using var resp = await httpFactory.CreateClient(nameof(PepTokenProvider)).PostAsync(o.StsTokenUrl, new FormUrlEncodedContent(form), ct);
            if (!resp.IsSuccessStatusCode)
                throw new GatewayUnavailableException($"STS refused the enforcement point's token request ({(int)resp.StatusCode}).");
            var token = (await resp.Content.ReadFromJsonAsync<TokenResponse>(ct))!;
            _cached = (token.access_token, clock.GetUtcNow().AddSeconds(Math.Max(0, token.expires_in - 60)));
            return token.access_token;
        }
        catch (HttpRequestException ex) { throw new GatewayUnavailableException("STS unreachable.", ex); }
        finally { _gate.Release(); }
    }
}

/// <summary>Asks the decision service, sending the agent's token and this enforcement point's own token.</summary>
public sealed class DecisionClient(HttpClient http, PepTokenProvider pep, IOptions<EnforcementOptions> options, ILogger<DecisionClient> logger)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    private sealed record VisibleTools(List<string> tools);

    /// <summary>Tool ids the agent may be offered, from the decision service (fails closed: errors throw).</summary>
    public async Task<IReadOnlyList<string>> VisibleToolsAsync(string agentToken, CancellationToken ct)
    {
        using var msg = new HttpRequestMessage(HttpMethod.Get, $"{options.Value.PdpUrl.TrimEnd('/')}/v1/tools/visible");
        msg.Headers.Authorization = new AuthenticationHeaderValue("Bearer", agentToken);
        msg.Headers.TryAddWithoutValidation("X-Pep-Authorization", "Bearer " + await pep.GetAsync(ct));
        try
        {
            using var resp = await http.SendAsync(msg, ct);
            if (resp.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden) throw new AgentUnauthorizedException();
            if (!resp.IsSuccessStatusCode) throw new GatewayUnavailableException($"Decision service returned {(int)resp.StatusCode}.");
            return (await resp.Content.ReadFromJsonAsync<VisibleTools>(Json, ct))?.tools ?? [];
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            throw new GatewayUnavailableException("Decision service unreachable.", ex);
        }
    }

    public async Task<DecisionResponse> DecideAsync(string agentToken, DecisionRequest request, CancellationToken ct)
    {
        using var msg = new HttpRequestMessage(HttpMethod.Post, $"{options.Value.PdpUrl.TrimEnd('/')}/v1/decisions")
        {
            Content = JsonContent.Create(request, options: Json)
        };
        msg.Headers.Authorization = new AuthenticationHeaderValue("Bearer", agentToken);
        msg.Headers.TryAddWithoutValidation("X-Pep-Authorization", "Bearer " + await pep.GetAsync(ct));
        try
        {
            using var resp = await http.SendAsync(msg, ct);
            if (resp.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
            {
                var detail = resp.Headers.WwwAuthenticate.ToString();
                if (detail.Contains("invalid_pep_token") || (await resp.Content.ReadAsStringAsync(ct)).Contains("invalid_pep_token"))
                    throw new GatewayUnavailableException("Decision service refused this enforcement point's token.");
                throw new AgentUnauthorizedException();
            }
            if (!resp.IsSuccessStatusCode)
                throw new GatewayUnavailableException($"Decision service returned {(int)resp.StatusCode}.");
            return (await resp.Content.ReadFromJsonAsync<DecisionResponse>(Json, ct))
                   ?? throw new GatewayUnavailableException("Empty decision.");
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            logger.LogWarning(ex, "Decision service call failed");
            throw new GatewayUnavailableException("Decision service unreachable.", ex);
        }
    }
}

/// <summary>Swaps the agent's gateway token for a short-lived token only one tool accepts (RFC 8693 with audience).</summary>
public sealed class ToolTokenClient(HttpClient http, IOptions<EnforcementOptions> options)
{
    /// <summary>
    /// A token for reading a tool server's catalogue (MCP tools/list). It names no user, agent or decision,
    /// so tool servers accept it for discovery only.
    /// </summary>
    public async Task<string> DiscoveryTokenAsync(string audience, CancellationToken ct)
    {
        var o = options.Value;
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials", ["client_id"] = o.ClientId, ["client_secret"] = o.ClientSecret,
            ["audience"] = audience, ["scope"] = "mcp.discover"
        };
        try
        {
            using var resp = await http.PostAsync(o.StsTokenUrl, new FormUrlEncodedContent(form), ct);
            if (!resp.IsSuccessStatusCode)
                throw new GatewayUnavailableException($"STS refused the discovery token ({(int)resp.StatusCode}).");
            return (await resp.Content.ReadFromJsonAsync<TokenResponse>(ct))!.access_token;
        }
        catch (HttpRequestException ex) { throw new GatewayUnavailableException("STS unreachable.", ex); }
    }

    public async Task<string> ExchangeAsync(string gatewayToken, string audience, string decisionId, int? ttlSeconds, CancellationToken ct)
    {
        var o = options.Value;
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange",
            ["client_id"] = o.ClientId, ["client_secret"] = o.ClientSecret,
            ["subject_token"] = gatewayToken,
            ["subject_token_type"] = "urn:ietf:params:oauth:token-type:access_token",
            ["audience"] = audience, ["decision_id"] = decisionId
        };
        if (ttlSeconds is { } ttl) form["ttl"] = ttl.ToString(System.Globalization.CultureInfo.InvariantCulture);
        try
        {
            using var resp = await http.PostAsync(o.StsTokenUrl, new FormUrlEncodedContent(form), ct);
            if (!resp.IsSuccessStatusCode)
                throw new GatewayUnavailableException($"STS refused the tool token ({(int)resp.StatusCode}).");
            return (await resp.Content.ReadFromJsonAsync<TokenResponse>(ct))!.access_token;
        }
        catch (HttpRequestException ex) { throw new GatewayUnavailableException("STS unreachable.", ex); }
    }
}
