using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace DecisionGateway.Sts;

/// <summary>
/// Fetches and caches signing keys of trusted identity providers (JWKS), refreshing every
/// 10 minutes or at once when a token carries an unknown key id (provider key rotation).
/// </summary>
public sealed class ExternalIssuers(IOptions<StsOptions> options, IHttpClientFactory http, TimeProvider clock, ILogger<ExternalIssuers> logger)
{
    private static readonly TimeSpan Refresh = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan MinRefetch = TimeSpan.FromSeconds(30);
    private readonly ConcurrentDictionary<string, (IList<SecurityKey> Keys, DateTimeOffset At)> _cache = new();

    public TrustedIssuer? Find(string issuer) => options.Value.TrustedIssuers.FirstOrDefault(t => t.Issuer == issuer);

    public async Task<IList<SecurityKey>> GetKeysAsync(TrustedIssuer issuer, string? kid, CancellationToken ct = default)
    {
        var now = clock.GetUtcNow();
        if (_cache.TryGetValue(issuer.Issuer, out var entry))
        {
            var fresh = now - entry.At < Refresh;
            var known = kid is null || entry.Keys.Any(k => k.KeyId == kid);
            if (fresh && (known || now - entry.At < MinRefetch)) return entry.Keys;
        }

        try
        {
            var json = await http.CreateClient("jwks").GetStringAsync(issuer.JwksUri, ct);
            var keys = new JsonWebKeySet(json).GetSigningKeys();
            _cache[issuer.Issuer] = (keys, now);
            return keys;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            logger.LogWarning("Could not fetch JWKS for {Issuer}: {Error}", issuer.Issuer, ex.Message);
            return _cache.TryGetValue(issuer.Issuer, out var stale) ? stale.Keys : [];
        }
    }
}
