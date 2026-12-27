using DecisionGateway.Abstractions;
using Microsoft.AspNetCore.Http;

namespace DecisionGateway.Enforcement.Core;

/// <summary>
/// Checks the agent's token and DPoP proof at this enforcement point (P2.8): a DPoP-bound token must come with an unused
/// proof from its key for this method and URL, so a token captured on the way is useless without the agent's key. The
/// decision service trusts this check for tokens this enforcement point forwards. One check per request.
/// </summary>
public sealed class DpopGuard(IDpopReplayCache replay, TimeProvider clock, DpopNonces? nonces = null)
{
    private const string ItemKey = "dg.dpop";

    public async ValueTask<DpopCheck> CheckAsync(HttpContext http)
    {
        if (http.Items[ItemKey] is DpopCheck done) return done;
        var r = http.Request;
        var check = await Dpop.CheckAsync(r.Headers.Authorization, r.Headers[Dpop.Header].ToArray()!, r.Method,
            $"{r.Scheme}://{r.Host}{r.PathBase}{r.Path}", clock.GetUtcNow(), replay,
            nonces is { Required: true } n ? n.IsValid : null);
        http.Items[ItemKey] = check;
        return check;
    }

    /// <summary>When nonces are required, the nonce a client should sign its next proof with; sent on every response.</summary>
    public string? CurrentNonce => nonces is { Required: true } n ? n.Current() : null;

    /// <summary>The proof is for this enforcement point only: never forward it to a tool.</summary>
    public static void StripProof(HttpRequest r) => r.Headers.Remove(Dpop.Header);
}
