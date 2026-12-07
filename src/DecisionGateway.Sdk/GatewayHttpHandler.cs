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
    private static readonly AsyncLocal<string?> Key = new();

    public static string? IdempotencyKey => Key.Value;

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

        var response = await base.SendAsync(request, ct);
        // Expired or revoked token (or a step-up, where a fresh token is harmless): get a new one next
        // time. The request is not replayed here: a tool call must not run twice without the caller knowing.
        if (response.StatusCode == HttpStatusCode.Unauthorized) tokens.Invalidate();
        return response;
    }
}
