using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using DecisionGateway.Abstractions;

namespace DecisionGateway.Sdk;

/// <summary>
/// Typed client for the decision service, sending the agent's own gateway token. Agents use it to check a
/// tool call in-process (tools without a gateway proxy in front) or to see which tools they may use.
/// Errors throw <see cref="DecisionGatewayException"/>: callers must treat them as "not allowed".
/// </summary>
public sealed class GatewayDecisionClient(HttpClient http, GatewayTokenProvider tokens, GatewayAgentOptions options)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() } };

    private string BaseUrl => options.PdpUrl?.TrimEnd('/')
        ?? throw new InvalidOperationException("Set GatewayAgentOptions.PdpUrl to call the decision service.");

    public Task<DecisionResponse> DecideAsync(DecisionRequest request, CancellationToken ct = default) =>
        SendAsync<DecisionResponse>(HttpMethod.Post, "/v1/decisions", request, ct);

    /// <summary>Up to 50 decisions in one call, in request order.</summary>
    public async Task<IReadOnlyList<DecisionResponse>> DecideBatchAsync(IEnumerable<DecisionRequest> requests, CancellationToken ct = default)
    {
        var list = requests.ToList();
        if (list.Count is 0 or > 50) throw new ArgumentException("A batch holds 1 to 50 requests.", nameof(requests));
        return (await SendAsync<BatchResult>(HttpMethod.Post, "/v1/decisions:batch", new { requests = list }, ct)).Results;
    }

    /// <summary>
    /// The approval request this agent's call opened (same user and agent only), with the signed grant once a
    /// person approved it. Null when there is no such request for this caller.
    /// </summary>
    public async Task<ApprovalStatusView?> GetApprovalAsync(string approvalId, CancellationToken ct = default)
    {
        try { return await SendAsync<ApprovalStatusView>(HttpMethod.Get, $"/v1/approvals/{Uri.EscapeDataString(approvalId)}", null, ct); }
        catch (DecisionGatewayException e) when (e.StatusCode == 404) { return null; }
    }

    /// <summary>Tool ids this agent (for its user, if any) may be offered.</summary>
    public async Task<IReadOnlyList<string>> VisibleToolsAsync(CancellationToken ct = default) =>
        (await SendAsync<VisibleTools>(HttpMethod.Get, "/v1/tools/visible", null, ct)).Tools;

    /// <summary>
    /// Reports untrusted content this agent read outside the gateway, such as a web page it fetched itself (P3.3): its
    /// run is tainted, so later calls that change things or send data out need a person's approval. Taint can't be
    /// cleared. <paramref name="source"/>: what was read, 1-64 letters, digits, spaces and <c>. - _ : /</c>.
    /// </summary>
    public Task ReportUntrustedContentAsync(string source, CancellationToken ct = default) =>
        SendAsync<System.Text.Json.JsonElement>(HttpMethod.Post, "/v1/runs/taint", new RunTaintRequest(source, GatewayCall.RunId), ct);

    private async Task<T> SendAsync<T>(HttpMethod method, string path, object? body, CancellationToken ct)
    {
        // A decision has no side effects, so one retry with a fresh token after a 401 is safe.
        for (var attempt = 0; ; attempt++)
        {
            using var msg = new HttpRequestMessage(method, BaseUrl + path);
            if (body is not null) msg.Content = JsonContent.Create(body, options: Json);
            await tokens.AuthorizeAsync(msg, ct);
            try
            {
                using var resp = await http.SendAsync(msg, ct);
                if (resp.StatusCode == HttpStatusCode.Unauthorized && attempt == 0) { tokens.Invalidate(); continue; }
                if (!resp.IsSuccessStatusCode)
                    throw new DecisionGatewayException($"The decision service answered {(int)resp.StatusCode}.", (int)resp.StatusCode);
                return await resp.Content.ReadFromJsonAsync<T>(Json, ct)
                       ?? throw new DecisionGatewayException("The decision service returned an empty answer.");
            }
            catch (Exception ex) when (ex is HttpRequestException or JsonException or TaskCanceledException && !ct.IsCancellationRequested)
            {
                throw new DecisionGatewayException("The decision service is unreachable.", null, ex);
            }
        }
    }

    private sealed record BatchResult(List<DecisionResponse> Results);
    private sealed record VisibleTools(List<string> Tools);
}
