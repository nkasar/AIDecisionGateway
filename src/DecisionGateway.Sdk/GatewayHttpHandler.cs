using System.Net;
using System.Net.Http.Headers;
using System.Text.RegularExpressions;

namespace DecisionGateway.Sdk;

/// <summary>
/// Per-call context that flows with the async call (an <see cref="AsyncLocal{T}"/>), so an agent framework
/// can attach an idempotency key to whatever HTTP or MCP request the tool call ends up sending.
/// </summary>
public static partial class GatewayCall
{
    public const string IdempotencyHeader = "Idempotency-Key";

    /// <summary>Carries a signed approval grant for the call (the MCP proxy also accepts it in <c>_meta</c>).</summary>
    public const string ApprovalHeader = "Gateway-Approval";
    private static readonly AsyncLocal<string?> Key = new();
    private static readonly AsyncLocal<string?> Grant = new();
    private static readonly AsyncLocal<string?> CurrentRun = new();

    /// <summary>Names the agent run a call belongs to, for the gateway's per-run limits (the MCP proxy also accepts <c>_meta</c>).</summary>
    public const string RunHeader = "Gateway-Run";

    /// <summary>The run gateway calls are counted against, if one was started with <see cref="BeginRun"/>.</summary>
    public static string? RunId => CurrentRun.Value;

    /// <summary>
    /// Starts a run (e.g. one task or conversation turn of the agent): calls until disposed count against the agent's
    /// per-run limits (calls, cost, minutes). Without one, the gateway counts per token (<c>task_id</c>).
    /// </summary>
    public static IDisposable BeginRun(string? runId = null)
    {
        runId ??= "run-" + Guid.CreateVersion7().ToString("N");
        if (!IsValidKey(runId)) throw new ArgumentException("Run ids are 1-128 characters: letters, digits, '-', '_', '.', ':'.", nameof(runId));
        var previous = CurrentRun.Value;
        CurrentRun.Value = runId;
        return new RestoreRun(previous);
    }

    private sealed class RestoreRun(string? previous) : IDisposable
    {
        public void Dispose() => CurrentRun.Value = previous;
    }

    public static string? IdempotencyKey => Key.Value;

    /// <summary>The approval grant sent with this call, if it is being resumed after approval.</summary>
    public static string? ApprovalGrant => Grant.Value;

    /// <summary>Sends <paramref name="grant"/> with gateway requests (and in-process decisions) until disposed.</summary>
    public static IDisposable WithApprovalGrant(string grant)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(grant);
        var previous = Grant.Value;
        Grant.Value = grant;
        return new RestoreGrant(previous);
    }

    private sealed class RestoreGrant(string? previous) : IDisposable
    {
        public void Dispose() => Grant.Value = previous;
    }

    /// <summary>Sends <paramref name="key"/> as <c>Idempotency-Key</c> on gateway requests until disposed.</summary>
    public static IDisposable WithIdempotencyKey(string key)
    {
        if (!IsValidKey(key)) throw new ArgumentException("Idempotency keys are 1-128 characters: letters, digits, '-', '_', '.', ':'.", nameof(key));
        var previous = Key.Value;
        Key.Value = key;
        return new Restore(previous);
    }

    public static bool IsValidKey(string? key) => key is not null && KeyPattern().IsMatch(key);

    /// <summary>A valid key derived from any id (e.g. a model's tool call id), stable for the same id.</summary>
    public static string KeyFrom(string id)
    {
        if (IsValidKey(id)) return id;
        var hash = System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(id));
        return "call-" + Convert.ToHexStringLower(hash)[..32];
    }

    private sealed class Restore(string? previous) : IDisposable
    {
        public void Dispose() => Key.Value = previous;
    }

    [GeneratedRegex(@"^[A-Za-z0-9\-_.:]{1,128}$")]
    private static partial Regex KeyPattern();
}

/// <summary>
/// Adds the agent's gateway token (and the current call's idempotency key) to every request. Use it for
/// the gateway HTTP proxy and the MCP proxy; never point it at anything else, since it sends the token.
/// </summary>
public sealed class GatewayHttpHandler(GatewayTokenProvider tokens) : DelegatingHandler
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await tokens.GetTokenAsync(ct));
        if (GatewayCall.IdempotencyKey is { } key && !request.Headers.Contains(GatewayCall.IdempotencyHeader))
            request.Headers.TryAddWithoutValidation(GatewayCall.IdempotencyHeader, key);
        if (GatewayCall.ApprovalGrant is { } grant && !request.Headers.Contains(GatewayCall.ApprovalHeader))
            request.Headers.TryAddWithoutValidation(GatewayCall.ApprovalHeader, grant);
        if (GatewayCall.RunId is { } run && !request.Headers.Contains(GatewayCall.RunHeader))
            request.Headers.TryAddWithoutValidation(GatewayCall.RunHeader, run);

        var response = await base.SendAsync(request, ct);
        // Expired or revoked token (or a step-up, where a fresh token is harmless): get a new one next
        // time. The request is not replayed here: a tool call must not run twice without the caller knowing.
        if (response.StatusCode == HttpStatusCode.Unauthorized) tokens.Invalidate();
        return response;
    }
}
