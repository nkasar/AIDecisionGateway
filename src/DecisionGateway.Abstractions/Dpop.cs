using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace DecisionGateway.Abstractions;

/// <summary>
/// DPoP (RFC 9449, P2.8): an agent proves it holds the private key its gateway token is bound to (<c>cnf.jkt</c>), with
/// a fresh signed proof on every request. A token stolen without its key is useless. ES256 (P-256) only; built on the
/// .NET crypto library, so the SDK needs no JOSE package.
/// </summary>
public static class Dpop
{
    /// <summary>The Authorization scheme for a DPoP-bound token, and the name of the proof header.</summary>
    public const string Scheme = "DPoP";
    public const string Header = "DPoP";
    public const string ProofType = "dpop+jwt";
    public const string Algorithm = "ES256";
    public static readonly string[] Algorithms = [Algorithm];

    /// <summary>Error codes (RFC 9449 section 7.1, RFC 6750).</summary>
    public const string InvalidProof = "invalid_dpop_proof";
    public const string InvalidToken = "invalid_token";

    /// <summary>RFC 9449 section 8: the server wants a proof with the nonce it sends in <see cref="NonceHeader"/>.</summary>
    public const string UseNonce = "use_dpop_nonce";
    public const string NonceHeader = "DPoP-Nonce";

    /// <summary>How old a proof may be, and how far ahead of our clock its <c>iat</c> may be.</summary>
    public static readonly TimeSpan MaxAge = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan ClockSkew = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Whether the agent's tokens must be DPoP-bound: the manifest's <c>requireDpop</c>, else on for tier 2 and up (an
    /// agent's grants never exceed its tier, so this is "agents that may use tier-2+ tools").
    /// </summary>
    public static bool RequiredFor(AgentDescriptor agent) => agent.RequireDpop ?? agent.RiskTier >= 2;

    /// <summary>
    /// P3.5: the token-exchange form field for a proof made with the subject token's key, when that token is DPoP-bound
    /// and another agent exchanges it. It shows the token's holder agreed to this one exchange.
    /// </summary>
    public const string SubjectProofParameter = "subject_token_dpop";

    /// <summary>The claim of a subject-token proof naming the agent the holder delegates to (<c>agent:b</c>).</summary>
    public const string DelegateClaim = "delegate";

    /// <summary><c>ath</c>: base64url of the SHA-256 of the access token.</summary>
    public static string AccessTokenHash(string accessToken) => Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(accessToken)));

    /// <summary>The <c>htu</c> form of a URL: scheme, host, port and path, without query or fragment.</summary>
    public static string Htu(string url)
    {
        var u = new Uri(url);
        return u.GetComponents(UriComponents.SchemeAndServer | UriComponents.Path, UriFormat.UriEscaped);
    }

    /// <summary>The <c>cnf.jkt</c> of a JWT access token, without checking its signature (callers validate the token itself).</summary>
    public static string? ThumbprintOf(string accessToken)
    {
        var parts = accessToken.Split('.');
        if (parts.Length != 3) return null;
        try
        {
            using var payload = JsonDocument.Parse(FromBase64Url(parts[1]));
            return payload.RootElement.TryGetProperty("cnf", out var cnf) && cnf.ValueKind == JsonValueKind.Object
                   && cnf.TryGetProperty("jkt", out var jkt) && jkt.ValueKind == JsonValueKind.String ? jkt.GetString() : null;
        }
        catch (Exception e) when (e is FormatException or JsonException) { return null; }
    }

    /// <summary>
    /// Checks a request's token and proof (RFC 9449 section 7): a bound token needs the DPoP scheme and a valid, unused
    /// proof from its key for this method and URL; a Bearer token must not be bound; a DPoP-scheme token must be bound.
    /// </summary>
    /// <param name="authorization">The Authorization header.</param>
    /// <param name="proofs">The DPoP header values.</param>
    /// <param name="nonceValid">When set (P3.7), proofs must carry a nonce this server issued (RFC 9449 section 8).</param>
    public static async ValueTask<DpopCheck> CheckAsync(string? authorization, IReadOnlyList<string> proofs, string method, string url,
                                  DateTimeOffset now, IDpopReplayCache replay, Func<string?, bool>? nonceValid = null)
    {
        var (scheme, token) = ParseAuthorization(authorization);
        if (token is null)
            return DpopCheck.Fail(InvalidToken, "Send the agent's gateway token as 'DPoP <token>' (bound tokens) or 'Bearer <token>'.");
        var jkt = ThumbprintOf(token);
        if (scheme == Scheme)
        {
            if (jkt is null) return DpopCheck.Fail(InvalidToken, "The DPoP scheme was used with a token that is not DPoP-bound.", token);
        }
        else
        {
            if (jkt is not null) return DpopCheck.Fail(InvalidToken, "This token is DPoP-bound: send it as 'DPoP <token>' with a DPoP proof.", token);
            if (proofs.Count > 0) return DpopCheck.Fail(InvalidProof, "A DPoP proof was sent with a Bearer token.", token);
            return new DpopCheck(true, token, Scheme: "Bearer");
        }
        if (proofs.Count != 1) return DpopCheck.Fail(InvalidProof, "Send exactly one DPoP proof with a DPoP-bound token.", token);

        var proof = DpopProof.Validate(proofs[0], method, url, now, token);
        if (!proof.Valid) return DpopCheck.Fail(InvalidProof, proof.Error!, token);
        if (!string.Equals(proof.Thumbprint, jkt, StringComparison.Ordinal))
            return DpopCheck.Fail(InvalidProof, "The DPoP proof was signed with a different key than the token is bound to.", token);
        if (nonceValid is not null && !nonceValid(proof.Nonce))
            return DpopCheck.Fail(UseNonce, "Sign the DPoP proof with the nonce in the DPoP-Nonce header.", token);
        if (!await replay.TryUseAsync($"{proof.Thumbprint}:{proof.Jti}", proof.IssuedAt!.Value + MaxAge + ClockSkew))
            return DpopCheck.Fail(InvalidProof, "This DPoP proof was already used.", token);
        return new DpopCheck(true, token, Scheme, jkt);
    }

    /// <summary>The <c>WWW-Authenticate</c> challenge for a failed check.</summary>
    public static string Challenge(string error, string description) =>
        $"{Scheme} error=\"{error}\", error_description=\"{description.Replace("\"", "'")}\", algs=\"{Algorithm}\"";

    public static (string? Scheme, string? Token) ParseAuthorization(string? authorization)
    {
        if (string.IsNullOrWhiteSpace(authorization)) return (null, null);
        var space = authorization.IndexOf(' ');
        if (space <= 0) return (null, null);
        var token = authorization[(space + 1)..].Trim();
        if (token.Length == 0) return (null, null);
        var scheme = authorization[..space];
        if (scheme.Equals(Scheme, StringComparison.OrdinalIgnoreCase)) return (Scheme, token);
        if (scheme.Equals("Bearer", StringComparison.OrdinalIgnoreCase)) return ("Bearer", token);
        return (null, null);
    }

    internal static string Base64Url(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    internal static byte[] FromBase64Url(string s)
    {
        var b = s.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(b.PadRight(b.Length + (4 - b.Length % 4) % 4, '='));
    }
}

/// <summary>The outcome of <see cref="Dpop.CheckAsync"/>: the token, and its key thumbprint when it is bound.</summary>
public sealed record DpopCheck(bool Ok, string? Token, string? Scheme = null, string? Thumbprint = null, string? Error = null, string? Description = null)
{
    public static DpopCheck Fail(string error, string description, string? token = null) => new(false, token, Error: error, Description: description);
}

/// <summary>A validated proof's key thumbprint (RFC 7638), <c>jti</c> and issue time; or why it is invalid.</summary>
public sealed record DpopProofResult(bool Valid, string? Thumbprint = null, string? Jti = null, DateTimeOffset? IssuedAt = null, string? Error = null, string? Nonce = null,
    string? Delegate = null)
{
    public static DpopProofResult Invalid(string error) => new(false, Error: error);
}

public static class DpopProof
{
    /// <summary>
    /// Validates a DPoP proof JWT (RFC 9449 section 4.3): <c>typ</c> dpop+jwt, ES256, a public P-256 <c>jwk</c> that
    /// verifies the signature, <c>htm</c> and <c>htu</c> matching the request, <c>iat</c> within the allowed window, a
    /// <c>jti</c>, and, when an access token is presented, <c>ath</c> matching it. Replay is the caller's check.
    /// </summary>
    public static DpopProofResult Validate(string proof, string method, string url, DateTimeOffset now, string? accessToken = null)
    {
        var parts = proof.Split('.');
        if (parts.Length != 3 || parts.Any(p => p.Length == 0)) return DpopProofResult.Invalid("The DPoP proof is not a signed JWT.");
        try
        {
            using var header = JsonDocument.Parse(Dpop.FromBase64Url(parts[0]));
            using var payload = JsonDocument.Parse(Dpop.FromBase64Url(parts[1]));
            var h = header.RootElement;
            var p = payload.RootElement;
            if (Str(h, "typ") != Dpop.ProofType) return DpopProofResult.Invalid("The DPoP proof's typ must be dpop+jwt.");
            if (Str(h, "alg") != Dpop.Algorithm) return DpopProofResult.Invalid("The DPoP proof must be signed with ES256.");
            if (!h.TryGetProperty("jwk", out var jwk) || jwk.ValueKind != JsonValueKind.Object)
                return DpopProofResult.Invalid("The DPoP proof has no jwk header.");
            if (jwk.TryGetProperty("d", out _)) return DpopProofResult.Invalid("The DPoP proof's jwk must not contain a private key.");
            if (Str(jwk, "kty") != "EC" || Str(jwk, "crv") != "P-256" || Str(jwk, "x") is not { } x || Str(jwk, "y") is not { } y)
                return DpopProofResult.Invalid("The DPoP proof's jwk must be a P-256 EC public key.");

            byte[] xb = Dpop.FromBase64Url(x), yb = Dpop.FromBase64Url(y);
            if (xb.Length != 32 || yb.Length != 32) return DpopProofResult.Invalid("The DPoP proof's jwk coordinates are malformed.");
            using (var key = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = xb, Y = yb } }))
            {
                var signature = Dpop.FromBase64Url(parts[2]);
                if (signature.Length != 64 || !key.VerifyData(Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), signature, HashAlgorithmName.SHA256))
                    return DpopProofResult.Invalid("The DPoP proof's signature does not verify.");
            }

            if (Str(p, "jti") is not { Length: > 0 and <= 256 } jti) return DpopProofResult.Invalid("The DPoP proof has no jti.");
            if (Str(p, "htm") != method) return DpopProofResult.Invalid($"The DPoP proof is for another HTTP method (expected {method}).");
            if (Str(p, "htu") is not { } htu || !SameTarget(htu, url)) return DpopProofResult.Invalid($"The DPoP proof is for another URL (expected {Dpop.Htu(url)}).");
            if (!p.TryGetProperty("iat", out var iatEl) || iatEl.ValueKind != JsonValueKind.Number || !iatEl.TryGetInt64(out var iatSeconds))
                return DpopProofResult.Invalid("The DPoP proof has no iat.");
            var iat = DateTimeOffset.FromUnixTimeSeconds(iatSeconds);
            if (iat > now + Dpop.ClockSkew || iat < now - Dpop.MaxAge - Dpop.ClockSkew)
                return DpopProofResult.Invalid("The DPoP proof is too old or from the future; check the clock.");
            if (accessToken is not null && Str(p, "ath") != Dpop.AccessTokenHash(accessToken))
                return DpopProofResult.Invalid("The DPoP proof's ath does not match the access token.");

            return new DpopProofResult(true, Thumbprint(Dpop.Base64Url(xb), Dpop.Base64Url(yb)), jti, iat, Nonce: Str(p, "nonce"),
                Delegate: Str(p, Dpop.DelegateClaim));
        }
        catch (Exception e) when (e is FormatException or JsonException or CryptographicException or ArgumentException)
        {
            return DpopProofResult.Invalid("The DPoP proof is malformed.");
        }
    }

    /// <summary>RFC 7638 thumbprint of a P-256 key: SHA-256 of its required members in lexicographic order.</summary>
    public static string Thumbprint(string x, string y) =>
        Dpop.Base64Url(SHA256.HashData(Encoding.UTF8.GetBytes($"{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{x}\",\"y\":\"{y}\"}}")));

    private static bool SameTarget(string htu, string url)
    {
        try { return string.Equals(Dpop.Htu(htu), Dpop.Htu(url), StringComparison.Ordinal); }
        catch (UriFormatException) { return false; }
    }

    private static string? Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
}

/// <summary>
/// An agent's DPoP key pair: generated in memory per agent instance and never exported, so a token bound to it can't be
/// used anywhere else. Signs one fresh proof per request.
/// </summary>
public sealed class DpopKey : IDisposable
{
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly string _jwk;

    public DpopKey()
    {
        var q = _key.ExportParameters(false).Q;
        string x = Dpop.Base64Url(q.X), y = Dpop.Base64Url(q.Y);
        Thumbprint = DpopProof.Thumbprint(x, y);
        _jwk = $"{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{x}\",\"y\":\"{y}\"}}";
    }

    /// <summary>The key's RFC 7638 thumbprint: the <c>cnf.jkt</c> of tokens bound to it.</summary>
    public string Thumbprint { get; }

    /// <summary>A proof for one request; pass the access token for every request but the token request itself.</summary>
    /// <param name="nonce">The server's latest <c>DPoP-Nonce</c>, if it sent one.</param>
    /// <param name="delegate">P3.5: in a subject-token proof, the agent the token's holder lets exchange it (<c>agent:b</c>).</param>
    public string CreateProof(string method, string url, string? accessToken = null, DateTimeOffset? now = null, string? nonce = null,
        string? @delegate = null)
    {
        var header = $"{{\"typ\":\"{Dpop.ProofType}\",\"alg\":\"{Dpop.Algorithm}\",\"jwk\":{_jwk}}}";
        var claims = new Dictionary<string, object>
        {
            ["jti"] = Guid.NewGuid().ToString("N"),
            ["htm"] = method,
            ["htu"] = Dpop.Htu(url),
            ["iat"] = (now ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds()
        };
        if (accessToken is not null) claims["ath"] = Dpop.AccessTokenHash(accessToken);
        if (nonce is not null) claims["nonce"] = nonce;
        if (@delegate is not null) claims[Dpop.DelegateClaim] = @delegate;
        var signingInput = Dpop.Base64Url(Encoding.UTF8.GetBytes(header)) + "." + Dpop.Base64Url(JsonSerializer.SerializeToUtf8Bytes(claims));
        var signature = _key.SignData(Encoding.ASCII.GetBytes(signingInput), HashAlgorithmName.SHA256);
        return signingInput + "." + Dpop.Base64Url(signature);
    }

    /// <summary>
    /// P3.5: lets <paramref name="delegateAgent"/> (<c>agent:b</c>) exchange <paramref name="accessToken"/>, which is bound
    /// to this key, once at <paramref name="tokenEndpoint"/>. It goes in <see cref="Dpop.SubjectProofParameter"/>.
    /// </summary>
    public string CreateDelegationProof(string tokenEndpoint, string accessToken, string delegateAgent) =>
        CreateProof("POST", tokenEndpoint, accessToken, @delegate: delegateAgent);

    public void Dispose() => _key.Dispose();
}

/// <summary>Remembers used proofs (<c>jkt:jti</c>) until they would be too old anyway, so each proof works once.</summary>
public interface IDpopReplayCache
{
    /// <returns>False when the proof was already used.</returns>
    ValueTask<bool> TryUseAsync(string key, DateTimeOffset until);
}

/// <summary>In this process: each enforcement point checks the proofs sent to it, so replay is per endpoint.</summary>
public sealed class InMemoryDpopReplayCache(TimeProvider? clock = null) : IDpopReplayCache
{
    private readonly ConcurrentDictionary<string, DateTimeOffset> _used = new(StringComparer.Ordinal);
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private long _nextSweep;

    public ValueTask<bool> TryUseAsync(string key, DateTimeOffset until) => ValueTask.FromResult(TryUse(key, until));

    public bool TryUse(string key, DateTimeOffset until)
    {
        var now = _clock.GetUtcNow();
        if (now.ToUnixTimeSeconds() >= Interlocked.Read(ref _nextSweep))
        {
            Interlocked.Exchange(ref _nextSweep, now.ToUnixTimeSeconds() + 30);
            foreach (var (k, v) in _used) if (v <= now) _used.TryRemove(k, out _);
        }
        if (_used.TryAdd(key, until)) return true;
        if (_used.TryGetValue(key, out var existing) && existing <= now) { _used[key] = until; return true; }
        return false;
    }
}
