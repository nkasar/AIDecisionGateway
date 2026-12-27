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

    /// <summary>Largest answer passed back from the agent asked; a bigger one is refused, and a stream is ended there.</summary>
    public int MaxResponseBytes { get; set; } = 1024 * 1024;

    /// <summary>How long the agent asked may take to answer <c>message/send</c>, or to start a stream.</summary>
    public int AnswerSeconds { get; set; } = 100;

    /// <summary>How long one <c>message/stream</c> may last: no longer than a gateway token, so a stream doesn't outlive the caller's.</summary>
    public int StreamSeconds { get; set; } = 300;
}

/// <summary>
/// The A2A enforcement point (P3.5): one JSON-RPC <c>message/send</c> or <c>message/stream</c> from the calling agent to the agent it asks. The
/// caller's token and DPoP proof are checked here (as at the other proxies), the decision service decides whether the
/// caller may ask that agent, and only then is the message forwarded, with a token only the agent asked can use: 60
/// seconds, bound to the decision, exchanged once for its own gateway token with <c>act = [asked, ...caller]</c>. The
/// caller's token and proof never leave the proxy. A stream is passed on event by event, within a size and a time limit.
/// Fails closed.
/// </summary>
public sealed class A2aForwarder(A2aClient gateway, AgentCards cards, IHttpClientFactory http, IOptions<A2aProxyOptions> options,
    IOptions<EnforcementOptions> enforcement, DpopGuard dpop, ILogger<A2aForwarder> logger)
{
    public const string SendMethod = "message/send";
    public const string StreamMethod = "message/stream";
    public const string DecisionHeader = "Gateway-Decision";
    public const string RunHeader = "Gateway-Run";
    public const string EventStream = "text/event-stream";

    /// <summary>JSON-RPC error codes: the standard ones, A2A's unsupported operation, and the gateway's own.</summary>
    public const int ParseError = -32700, InvalidRequest = -32600, MethodNotFound = -32601, UnsupportedOperation = -32004,
        DelegationDenied = -32050, UnknownAgent = -32051, GatewayUnavailable = -32052, CardNotReviewed = -32053,
        LimitExceeded = -32054;

    public async Task<IResult> ForwardAsync(HttpContext context, string agent, CancellationToken ct)
    {
        var token = (await dpop.CheckAsync(context)).Token!;   // authenticated: JwtBearer ran the DPoP check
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
        if (method is not (SendMethod or StreamMethod))
            return Error(400, id, MethodNotFound, $"Only {SendMethod} and {StreamMethod} are offered through the gateway.");
        var tenant = context.User.FindFirst("tid")?.Value ?? Tenancy.Default;
        CardEntry? card;
        try { card = await cards.GetAsync(tenant, agent, ct); }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            logger.LogWarning(ex, "Registry unavailable; refusing the message to {Agent}", agent);
            return Error(503, id, GatewayUnavailable, "The gateway can't look the agent up right now; nothing was sent.");
        }
        if (card is null) return Error(404, id, UnknownAgent, $"No A2A agent '{agent}' is offered through the gateway.");
        // The card reviewed says whether the agent streams.
        if (method == StreamMethod && card is { Reachable: true, Streams: false })
            return Error(400, id, UnsupportedOperation, $"{agent} doesn't offer {StreamMethod}; use {SendMethod}.");

        var run = context.Request.Headers[RunHeader].FirstOrDefault();
        A2aDecision decision;
        try
        {
            decision = await gateway.DecideAsync(token, agent, method, Hash(rpc["params"]), ContentHash(rpc["params"]), run, ct);
        }
        catch (AgentUnauthorizedException) { return Error(401, id, InvalidRequest, "The agent token was not accepted."); }
        catch (GatewayUnavailableException ex)
        {
            logger.LogWarning(ex, "A2A decision unavailable; refusing the message to {Agent}", agent);
            return Error(503, id, GatewayUnavailable, "The gateway can't decide right now; nothing was sent.");
        }
        context.Response.Headers[DecisionHeader] = decision.DecisionId;
        var limited = decision.Reasons.Any(r => BudgetCodes.IsBudget(r.Code));
        if (limited && decision.RetryAfterSeconds is { } wait) context.Response.Headers.RetryAfter = wait.ToString(System.Globalization.CultureInfo.InvariantCulture);
        if (decision.Decision != DecisionOutcome.Permit)
            return Error(limited ? 429 : 403, id, limited ? LimitExceeded : DelegationDenied, decision.Reasons.FirstOrDefault()?.Message ?? "Not allowed.",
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
        // The asked agent's calls join the caller's run.
        if (run is not null) forward.Headers.TryAddWithoutValidation(RunHeader, run);
        if (method == StreamMethod) forward.Headers.Accept.ParseAdd(EventStream);
        using var time = CancellationTokenSource.CreateLinkedTokenSource(ct);
        time.CancelAfter(TimeSpan.FromSeconds(options.Value.AnswerSeconds));
        try
        {
            using var resp = await http.CreateClient(nameof(A2aForwarder)).SendAsync(forward, HttpCompletionOption.ResponseHeadersRead, time.Token);
            var upstream = await resp.Content.ReadAsStreamAsync(time.Token);
            if (method == StreamMethod && resp.IsSuccessStatusCode && resp.Content.Headers.ContentType?.MediaType == EventStream)
            {
                time.CancelAfter(TimeSpan.FromSeconds(options.Value.StreamSeconds));
                await RelayAsync(context, upstream, id, agent, time.Token, ct);
                return Results.Empty;
            }
            var answer = await ReadAsync(upstream, options.Value.MaxResponseBytes, time.Token);
            if (answer is null) return Error(502, id, GatewayUnavailable, $"{agent} answered with more than {options.Value.MaxResponseBytes} bytes.");
            return new Answer((int)resp.StatusCode, resp.Content.Headers.ContentType?.ToString() ?? "application/json", answer);
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or OperationCanceledException && !ct.IsCancellationRequested)
        {
            logger.LogWarning(ex, "A2A agent {Agent} unreachable", agent);
            return Error(502, id, GatewayUnavailable, $"{agent} can't be reached.");
        }
    }

    /// <summary>
    /// Passes a stream on as whole server-sent events, each as soon as it is complete, so the caller never gets half of
    /// one. When a limit ends the stream, or the agent breaks it off, the caller gets a last event with a JSON-RPC error.
    /// </summary>
    private async Task RelayAsync(HttpContext context, Stream upstream, JsonNode? id, string agent, CancellationToken time, CancellationToken ct)
    {
        context.Response.StatusCode = StatusCodes.Status200OK;
        context.Response.ContentType = EventStream;
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers["X-Accel-Buffering"] = "no";
        await context.Response.StartAsync(ct);

        using var pending = new MemoryStream();
        var chunk = new byte[16 * 1024];
        long total = 0;
        string? ended;
        try
        {
            while (true)
            {
                var n = await upstream.ReadAsync(chunk, time);
                if (n == 0) { ended = null; break; }
                if ((total += n) > options.Value.MaxResponseBytes) { ended = $"{agent} sent more than {options.Value.MaxResponseBytes} bytes; the stream was ended."; break; }
                var scanned = (int)pending.Length;
                pending.Write(chunk, 0, n);
                var complete = CompleteEvents(pending.GetBuffer().AsSpan(0, (int)pending.Length), scanned);
                if (complete == 0) continue;
                var buffered = pending.ToArray();
                await context.Response.Body.WriteAsync(buffered.AsMemory(0, complete), ct);
                await context.Response.Body.FlushAsync(ct);
                pending.SetLength(0);
                pending.Write(buffered, complete, buffered.Length - complete);
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { ended = $"The stream lasted longer than {options.Value.StreamSeconds} seconds and was ended."; }
        catch (Exception ex) when (ex is IOException or HttpRequestException && !ct.IsCancellationRequested) { ended = $"{agent} broke off the stream."; }
        if (ended is null) return;
        logger.LogWarning("A2A stream from {Agent} ended by the proxy: {Why}", agent, ended);
        var error = ErrorBody(id, GatewayUnavailable, ended, null).ToJsonString();
        await context.Response.Body.WriteAsync(System.Text.Encoding.UTF8.GetBytes($"data: {error}\n\n"), ct);
        await context.Response.Body.FlushAsync(ct);
    }

    /// <summary>The length of <paramref name="data"/> up to and including its last blank line (LF or CRLF); 0 without one.</summary>
    /// <param name="scanned">The bytes looked at before: an event's end can only be in what is new (or straddle it).</param>
    internal static int CompleteEvents(ReadOnlySpan<byte> data, int scanned)
    {
        for (var i = data.Length - 1; i >= Math.Max(1, scanned); i--)
            if (data[i] == '\n' && (data[i - 1] == '\n' || i >= 2 && data[i - 1] == '\r' && data[i - 2] == '\n')) return i + 1;
        return 0;
    }

    /// <summary>SHA-256 of the message's parts only: its ids are new each time, so a repeated message is told by what it says.</summary>
    internal static string ContentHash(JsonNode? @params) => Hash(((@params as JsonObject)?["message"] as JsonObject)?["parts"] ?? @params);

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
        return Results.Json(ErrorBody(id, code, message, data), statusCode: status);
    }

    private static JsonObject ErrorBody(JsonNode? id, int code, string message, JsonNode? data)
    {
        var error = new JsonObject { ["code"] = code, ["message"] = message };
        if (data is not null) error["data"] = data;
        return new JsonObject { ["jsonrpc"] = "2.0", ["id"] = id, ["error"] = error };
    }
}
