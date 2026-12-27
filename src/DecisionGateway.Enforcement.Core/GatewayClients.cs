using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Enforcement.Core;

public sealed class GatewayUnavailableException(string message, Exception? inner = null) : Exception(message, inner)
{
    /// <summary>The service gave no usable answer: unreachable, too slow, or cut off. Not when the caller itself went away.</summary>
    internal static bool Covers(Exception ex, CancellationToken caller) =>
        ex is HttpRequestException or IOException or JsonException || ex is OperationCanceledException && !caller.IsCancellationRequested;
}

/// <summary>The agent's token was refused by the decision service (missing, expired, wrong audience).</summary>
public sealed class AgentUnauthorizedException() : Exception("The agent token was not accepted by the decision service.");

internal sealed record TokenResponse(string access_token, int expires_in);

/// <summary>Client-credentials token for this enforcement point, cached until shortly before it expires.</summary>
public sealed class PepTokenProvider(IHttpClientFactory httpFactory, IOptions<EnforcementOptions> options, TimeProvider clock)
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private (string Token, DateTimeOffset Expires)? _cached;
    private int _failures;

    public async Task<string> GetAsync(CancellationToken ct)
    {
        if (_cached is { } c && c.Expires > clock.GetUtcNow()) return c.Token;
        var failures = Volatile.Read(ref _failures);
        await _gate.WaitAsync(ct);
        try
        {
            if (_cached is { } again && again.Expires > clock.GetUtcNow()) return again.Token;
            // The request this call waited for failed: don't make everyone in the queue wait for one more.
            if (failures != _failures) throw new GatewayUnavailableException("STS unreachable.");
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
        catch (Exception ex) when (GatewayUnavailableException.Covers(ex, ct))
        {
            Interlocked.Increment(ref _failures);
            throw new GatewayUnavailableException("STS unreachable.", ex);
        }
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
        catch (Exception ex) when (GatewayUnavailableException.Covers(ex, ct))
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
        catch (Exception ex) when (GatewayUnavailableException.Covers(ex, ct))
        {
            logger.LogWarning(ex, "Decision service call failed");
            throw new GatewayUnavailableException("Decision service unreachable.", ex);
        }
    }
}

/// <summary>The decision service's output check (P3.4), for results the enforcement point has to hand back.</summary>
public sealed class OutputCheckClient(HttpClient http, PepTokenProvider pep, IOptions<EnforcementOptions> options, ILogger<OutputCheckClient> logger)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    /// <summary>Sends the result; throws <see cref="GatewayUnavailableException"/> when the answer can't be had.</summary>
    public async Task<OutputCheckResponse> CheckAsync(string agentToken, string decisionId, OutputCheckRequest request, CancellationToken ct)
    {
        using var msg = new HttpRequestMessage(HttpMethod.Post, $"{options.Value.PdpUrl.TrimEnd('/')}/v1/decisions/{Uri.EscapeDataString(decisionId)}/output")
        {
            Content = JsonContent.Create(request, options: Json)
        };
        msg.Headers.Authorization = new AuthenticationHeaderValue("Bearer", agentToken);
        msg.Headers.TryAddWithoutValidation("X-Pep-Authorization", "Bearer " + await pep.GetAsync(ct));
        try
        {
            using var resp = await http.SendAsync(msg, ct);
            if (!resp.IsSuccessStatusCode)
                throw new GatewayUnavailableException($"Output check returned {(int)resp.StatusCode}: {await resp.Content.ReadAsStringAsync(ct)}");
            return await resp.Content.ReadFromJsonAsync<OutputCheckResponse>(Json, ct) ?? throw new GatewayUnavailableException("Empty output check.");
        }
        catch (Exception ex) when (GatewayUnavailableException.Covers(ex, ct))
        {
            logger.LogWarning(ex, "Output check for {DecisionId} failed", decisionId);
            throw new GatewayUnavailableException("Decision service unreachable for the output check.", ex);
        }
    }
}

/// <summary>What an enforcement point does with a tool's result (P3.4): hand it over (perhaps changed) or withhold it.</summary>
public sealed record OutputOutcome(bool Withheld, JsonNode? Content, string? Error = null, string? Message = null, OutputCheckResponse? Check = null)
{
    public const string TooLarge = "output_too_large", Unavailable = "output_unavailable", WithheldError = "output_withheld";
}

/// <summary>Applies output obligations: the size cap here, the rest through the output check, failing closed from tier 2.</summary>
public sealed class OutputEnforcer(OutputCheckClient client, ILogger<OutputEnforcer> logger)
{
    public const int FailClosedFromTier = 2;

    public async Task<OutputOutcome> ApplyAsync(EnforcementResult forwarded, ToolDescriptor tool, JsonNode? content, long bytes, string kind, CancellationToken ct)
    {
        var plan = forwarded.Plan!;
        if (plan.OutputMaxBytes is { } max && bytes > max)
            return new OutputOutcome(true, null, OutputOutcome.TooLarge, $"The tool's result ({bytes} bytes) is over this tool's limit of {max} bytes; it was withheld.");
        if (!plan.CheckOutput) return new OutputOutcome(false, content);
        try
        {
            var check = await client.CheckAsync(forwarded.AgentToken!, forwarded.Decision!.DecisionId, new OutputCheckRequest { Content = content, Kind = kind }, ct);
            return check.Verdict == OutputVerdict.Withheld
                ? new OutputOutcome(true, null, OutputOutcome.WithheldError, check.Reasons.FirstOrDefault()?.Message ?? "The result was withheld.", check)
                : new OutputOutcome(false, check.Content, Check: check);
        }
        catch (GatewayUnavailableException ex)
        {
            if (tool.RiskTier >= FailClosedFromTier)
                return new OutputOutcome(true, null, OutputOutcome.Unavailable, "The tool's result could not be checked; tier-2+ results are withheld.");
            logger.LogWarning(ex, "Passing the {Tool} result unchecked (tier {Tier})", tool.Id, tool.RiskTier);
            return new OutputOutcome(false, content);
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
        catch (Exception ex) when (GatewayUnavailableException.Covers(ex, ct)) { throw new GatewayUnavailableException("STS unreachable.", ex); }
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
        catch (Exception ex) when (GatewayUnavailableException.Covers(ex, ct)) { throw new GatewayUnavailableException("STS unreachable.", ex); }
    }
}

/// <summary>What the decision service answers the A2A proxy (P3.5): see <c>A2aGate</c>.</summary>
public sealed record A2aDecision(string DecisionId, DecisionOutcome Decision, string Agent, IReadOnlyList<string> Chain, IReadOnlyList<Reason> Reasons,
    int? RetryAfterSeconds = null);

/// <summary>
/// The A2A proxy's calls (P3.5): the decision whether the calling agent may ask another, and, when it may, a token only
/// the asked agent can exchange, once, for its own gateway token with <c>act = [asked, ...caller]</c>.
/// </summary>
public sealed class A2aClient(HttpClient http, PepTokenProvider pep, IOptions<EnforcementOptions> options, ILogger<A2aClient> logger)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public async Task<A2aDecision> DecideAsync(string agentToken, string agent, string method, string messageHash, string? contentHash, string? runId, CancellationToken ct)
    {
        using var msg = new HttpRequestMessage(HttpMethod.Post, $"{options.Value.PdpUrl.TrimEnd('/')}/v1/a2a/decisions")
        {
            Content = JsonContent.Create(new { agent, method, messageHash, contentHash, runId }, options: Json)
        };
        msg.Headers.Authorization = new AuthenticationHeaderValue("Bearer", agentToken);
        msg.Headers.TryAddWithoutValidation("X-Pep-Authorization", "Bearer " + await pep.GetAsync(ct));
        try
        {
            using var resp = await http.SendAsync(msg, ct);
            if (resp.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
            {
                if ((await resp.Content.ReadAsStringAsync(ct)) is var body && (body.Contains("invalid_pep_token") || body.Contains("pep_required")))
                    throw new GatewayUnavailableException("Decision service refused this enforcement point's token.");
                throw new AgentUnauthorizedException();
            }
            if (!resp.IsSuccessStatusCode) throw new GatewayUnavailableException($"Decision service returned {(int)resp.StatusCode}.");
            return (await resp.Content.ReadFromJsonAsync<A2aDecision>(Json, ct)) ?? throw new GatewayUnavailableException("Empty decision.");
        }
        catch (Exception ex) when (GatewayUnavailableException.Covers(ex, ct))
        {
            logger.LogWarning(ex, "Decision service call failed");
            throw new GatewayUnavailableException("Decision service unreachable.", ex);
        }
    }

    /// <summary>The token for <paramref name="agent"/>, bound to the decision that allowed it (audience <c>a2a:agent</c>, 60 s).</summary>
    public async Task<string> TokenForAsync(string gatewayToken, string agent, string decisionId, CancellationToken ct)
    {
        var o = options.Value;
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange",
            ["client_id"] = o.ClientId, ["client_secret"] = o.ClientSecret,
            ["subject_token"] = gatewayToken,
            ["subject_token_type"] = "urn:ietf:params:oauth:token-type:access_token",
            ["audience"] = "a2a:" + agent, ["decision_id"] = decisionId
        };
        try
        {
            using var resp = await http.PostAsync(o.StsTokenUrl, new FormUrlEncodedContent(form), ct);
            if (!resp.IsSuccessStatusCode)
                throw new GatewayUnavailableException($"STS refused the A2A token ({(int)resp.StatusCode}).");
            return (await resp.Content.ReadFromJsonAsync<TokenResponse>(ct))!.access_token;
        }
        catch (Exception ex) when (GatewayUnavailableException.Covers(ex, ct)) { throw new GatewayUnavailableException("STS unreachable.", ex); }
    }
}
