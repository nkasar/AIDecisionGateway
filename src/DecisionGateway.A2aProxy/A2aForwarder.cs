using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using DecisionGateway.Abstractions;
using DecisionGateway.Enforcement.Core;
using Microsoft.Extensions.Options;

namespace DecisionGateway.A2aProxy;

public sealed class A2aProxyOptions
{
    public const string Section = "A2aProxy";

    /// <summary>
    /// A2A server name (an agent's <c>a2a.server</c> in the registry) to its origin, e.g. <c>analytics</c> →
    /// <c>http://analytics:8080</c>. The card is read from <c>/.well-known/agent-card.json</c> there, and its <c>url</c>
    /// must be on the same origin.
    /// </summary>
    public Dictionary<string, string> Servers { get; set; } = new(StringComparer.Ordinal);

    /// <summary>How long a checked card is reused before it is read (and checked) again; a registry change rereads it at once.</summary>
    public int CardSeconds { get; set; } = 60;

    /// <summary>Largest answer passed back from the agent asked; a bigger one is refused.</summary>
    public int MaxResponseBytes { get; set; } = 1024 * 1024;
}

/// <summary>
/// The A2A enforcement point (P3.5): one JSON-RPC <c>message/send</c> from the calling agent to the agent it asks. The
/// caller's token and DPoP proof are checked here (as at the other proxies), the decision service decides whether the
/// caller may ask that agent, and only then is the message forwarded, with a token only the agent asked can use: 60
/// seconds, bound to the decision, exchanged once for its own gateway token with <c>act = [asked, ...caller]</c>. The
/// caller's token and proof never leave the proxy. Fails closed.
/// </summary>
public sealed class A2aForwarder(A2aClient gateway, AgentCards cards, IHttpClientFactory http, IOptions<A2aProxyOptions> options,
    IOptions<EnforcementOptions> enforcement, DpopGuard dpop, ILogger<A2aForwarder> logger)
{
    public const string SendMethod = "message/send";
    public const string StreamMethod = "message/stream";
    public const string DecisionHeader = "Gateway-Decision";

    /// <summary>JSON-RPC error codes: the standard ones, A2A's unsupported operation, and the gateway's own.</summary>
    public const int ParseError = -32700, InvalidRequest = -32600, MethodNotFound = -32601, UnsupportedOperation = -32004,
        DelegationDenied = -32050, UnknownAgent = -32051, GatewayUnavailable = -32052, CardNotReviewed = -32053;

    public async Task<IResult> ForwardAsync(HttpContext context, string agent, CancellationToken ct)
    {
        var token = dpop.Check(context).Token!;   // authenticated: JwtBearer ran the DPoP check
        var max = enforcement.Value.MaxBodyBytes;
        if (context.Request.ContentLength > max) return Error(413, null, InvalidRequest, $"The message is larger than {max} bytes.");
        var body = await ReadAsync(context.Request.Body, max, ct);
        if (body is null) return Error(413, null, InvalidRequest, $"The message is larger than {max} bytes.");

        JsonObject rpc;
        try { rpc = JsonNode.Parse(body) as JsonObject ?? throw new JsonException(); }
        catch (JsonException) { return Error(400, null, ParseError, "The body is not a JSON-RPC request."); }
        var id = rpc["id"]?.DeepClone();
        if (rpc["jsonrpc"]?.GetValueKind() != JsonValueKind.String || (string?)rpc["jsonrpc"] != "2.0" || rpc["method"]?.GetValueKind() != JsonValueKind.String)
            return Error(400, id, InvalidRequest, "A JSON-RPC 2.0 request with a method is required.");
        var method = (string)rpc["method"]!;
        if (method == StreamMethod) return Error(400, id, UnsupportedOperation, "Streaming (message/stream) isn't offered by the gateway yet; use message/send.");
        if (method != SendMethod) return Error(400, id, MethodNotFound, $"Only {SendMethod} is offered through the gateway.");
        var tenant = context.User.FindFirst("tid")?.Value ?? Tenancy.Default;
        CardEntry? card;
        try { card = await cards.GetAsync(tenant, agent, ct); }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            logger.LogWarning(ex, "Registry unavailable; refusing the message to {Agent}", agent);
            return Error(503, id, GatewayUnavailable, "The gateway can't look the agent up right now; nothing was sent.");
        }
        if (card is null) return Error(404, id, UnknownAgent, $"No A2A agent '{agent}' is offered through the gateway.");

        A2aDecision decision;
        try
        {
            decision = await gateway.DecideAsync(token, agent, method, Hash(rpc["params"]), context.Request.Headers["Gateway-Run"].FirstOrDefault(), ct);
        }
        catch (AgentUnauthorizedException) { return Error(401, id, InvalidRequest, "The agent token was not accepted."); }
        catch (GatewayUnavailableException ex)
        {
            logger.LogWarning(ex, "A2A decision unavailable; refusing the message to {Agent}", agent);
            return Error(503, id, GatewayUnavailable, "The gateway can't decide right now; nothing was sent.");
        }
        context.Response.Headers[DecisionHeader] = decision.DecisionId;
        if (decision.Decision != DecisionOutcome.Permit)
            return Error(403, id, DelegationDenied, decision.Reasons.FirstOrDefault()?.Message ?? "Not allowed.",
                new JsonObject
                {
                    ["decisionId"] = decision.DecisionId,
                    ["reasons"] = JsonSerializer.SerializeToNode(decision.Reasons, JsonSerializerOptions.Web)
                });

        // Decided first, so a refusal says why; but nothing goes to an agent whose card isn't the one reviewed.
        if (!card.Reachable)
            return card.Status == CardStatus.Unreachable
                ? Error(502, id, GatewayUnavailable, $"{agent} can't be reached; nothing was sent.")
                : Error(403, id, CardNotReviewed, $"{agent}'s agent card is not the one reviewed ({card.Status}); nothing was sent.",
                    new JsonObject { ["decisionId"] = decision.DecisionId, ["status"] = card.Status.ToString() });
        var endpoint = card.Endpoint!;

        string asked;
        try { asked = await gateway.TokenForAsync(token, agent, decision.DecisionId, ct); }
        catch (GatewayUnavailableException ex)
        {
            logger.LogWarning(ex, "No A2A token for {Agent}; refusing the message", agent);
            return Error(503, id, GatewayUnavailable, "The gateway can't issue the token right now; nothing was sent.");
        }

        using var forward = new HttpRequestMessage(HttpMethod.Post, endpoint) { Content = new ByteArrayContent(body) };
        forward.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        forward.Headers.Authorization = new AuthenticationHeaderValue("Bearer", asked);
        forward.Headers.TryAddWithoutValidation(DecisionHeader, decision.DecisionId);
        try
        {
            using var resp = await http.CreateClient(nameof(A2aForwarder)).SendAsync(forward, HttpCompletionOption.ResponseHeadersRead, ct);
            var answer = await ReadAsync(await resp.Content.ReadAsStreamAsync(ct), options.Value.MaxResponseBytes, ct);
            if (answer is null) return Error(502, id, GatewayUnavailable, $"{agent} answered with more than {options.Value.MaxResponseBytes} bytes.");
            return new Answer((int)resp.StatusCode, resp.Content.Headers.ContentType?.ToString() ?? "application/json", answer);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            logger.LogWarning(ex, "A2A agent {Agent} unreachable", agent);
            return Error(502, id, GatewayUnavailable, $"{agent} can't be reached.");
        }
    }

    /// <summary>SHA-256 of the params as JSON text, for the audit.</summary>
    internal static string Hash(JsonNode? @params) =>
        "sha256:" + Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(@params)));

    private static async Task<byte[]?> ReadAsync(Stream stream, int max, CancellationToken ct)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[16 * 1024];
        int n;
        while ((n = await stream.ReadAsync(chunk, ct)) > 0)
        {
            if (buffer.Length + n > max) return null;
            buffer.Write(chunk, 0, n);
        }
        return buffer.ToArray();
    }

    /// <summary>The asked agent's answer, as it came.</summary>
    private sealed class Answer(int status, string type, byte[] body) : IResult
    {
        public Task ExecuteAsync(HttpContext http)
        {
            http.Response.StatusCode = status;
            http.Response.ContentType = type;
            return http.Response.Body.WriteAsync(body).AsTask();
        }
    }

    internal static IResult Error(int status, JsonNode? id, int code, string message, JsonNode? data = null)
    {
        var error = new JsonObject { ["code"] = code, ["message"] = message };
        if (data is not null) error["data"] = data;
        return Results.Json(new JsonObject { ["jsonrpc"] = "2.0", ["id"] = id, ["error"] = error }, statusCode: status);
    }
}
