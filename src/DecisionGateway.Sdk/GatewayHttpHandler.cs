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
    private static readonly AsyncLocal<bool> Confirm = new();

    /// <summary>Asks, for a call that needs step-up, for a confirmation on the user's device (CIBA); the value is <c>device</c>.</summary>
    public const string ConfirmHeader = "Gateway-Confirm";

    /// <summary>True inside <see cref="WithConfirmOnDevice"/>.</summary>
    public static bool ConfirmOnDevice => Confirm.Value;

    /// <summary>
    /// Until disposed, a call that needs step-up sends a confirmation to the user's device instead of only being refused
    /// (the refusal then carries the confirmation's id; see <see cref="GatewayAgentOptions.ConfirmOnDevice"/>).
    /// </summary>
    public static IDisposable WithConfirmOnDevice()
    {
        var previous = Confirm.Value;
        Confirm.Value = true;
        return new RestoreConfirm(previous);
    }

    private sealed class RestoreConfirm(bool previous) : IDisposable
    {
        public void Dispose() => Confirm.Value = previous;
    }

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
        await tokens.AuthorizeAsync(request, ct);
        if (GatewayCall.IdempotencyKey is { } key && !request.Headers.Contains(GatewayCall.IdempotencyHeader))
            request.Headers.TryAddWithoutValidation(GatewayCall.IdempotencyHeader, key);
        if (GatewayCall.ApprovalGrant is { } grant && !request.Headers.Contains(GatewayCall.ApprovalHeader))
            request.Headers.TryAddWithoutValidation(GatewayCall.ApprovalHeader, grant);
        if (GatewayCall.RunId is { } run && !request.Headers.Contains(GatewayCall.RunHeader))
            request.Headers.TryAddWithoutValidation(GatewayCall.RunHeader, run);
        if (GatewayCall.ConfirmOnDevice && !request.Headers.Contains(GatewayCall.ConfirmHeader))
            request.Headers.TryAddWithoutValidation(GatewayCall.ConfirmHeader, "device");

        // A DPoP request may have to go again with a server nonce (P3.7): keep the body to send it twice.
        if (GatewayTokenProvider.SentProof(request) && request.Content is not null) await request.Content.LoadIntoBufferAsync(ct);
        var response = await base.SendAsync(request, ct);
        if (tokens.NoteNonce(request, response))
        {
            // Refused before anything ran (use_dpop_nonce): the same request again, with a proof that carries the nonce.
            using var again = await CloneAsync(request, ct);
            await tokens.AuthorizeAsync(again, ct);
            response.Dispose();
            response = await base.SendAsync(again, ct);
            tokens.NoteNonce(again, response);
        }
        // Expired or revoked token (or a step-up, where a fresh token is harmless): get a new one next
        // time. The request is not replayed here: a tool call must not run twice without the caller knowing.
        if (response.StatusCode == HttpStatusCode.Unauthorized) tokens.Invalidate();
        return response;
    }

    private static async Task<HttpRequestMessage> CloneAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var copy = new HttpRequestMessage(request.Method, request.RequestUri) { Version = request.Version, VersionPolicy = request.VersionPolicy };
        foreach (var (name, values) in request.Headers) copy.Headers.TryAddWithoutValidation(name, values);
        if (request.Content is not null)
        {
            copy.Content = new ByteArrayContent(await request.Content.ReadAsByteArrayAsync(ct));
            foreach (var (name, values) in request.Content.Headers) copy.Content.Headers.TryAddWithoutValidation(name, values);
        }
        foreach (var (key, value) in request.Options) ((IDictionary<string, object?>)copy.Options)[key] = value;
        return copy;
    }
}
