using System.Net.Http.Json;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Registry.Client;

/// <summary>Access token this service presents to the registry service (audience <c>registry</c>, scope <c>registry.read</c>).</summary>
public interface IRegistryTokenSource
{
    Task<string> GetTokenAsync(CancellationToken ct);
    void Invalidate();
}

/// <summary>Client-credentials token from the Gateway STS, cached until a minute before it expires.</summary>
public sealed class ClientCredentialsRegistryTokenSource(IHttpClientFactory httpFactory, IOptions<RegistryOptions> options, TimeProvider clock)
    : IRegistryTokenSource
{
    public const string HttpClientName = "registry-token";
    private readonly SemaphoreSlim _gate = new(1, 1);
    private (string Token, DateTimeOffset Expires)? _cached;

    private sealed record TokenResponse(string access_token, int expires_in);

    public void Invalidate() => _cached = null;

    public async Task<string> GetTokenAsync(CancellationToken ct)
    {
        if (_cached is { } c && c.Expires > clock.GetUtcNow()) return c.Token;
        await _gate.WaitAsync(ct);
        try
        {
            if (_cached is { } again && again.Expires > clock.GetUtcNow()) return again.Token;
            var o = options.Value;
            var form = new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials", ["client_id"] = o.ClientId, ["client_secret"] = o.ClientSecret,
                ["audience"] = o.Audience, ["scope"] = o.Scope
            };
            using var resp = await httpFactory.CreateClient(HttpClientName).PostAsync(o.TokenUrl, new FormUrlEncodedContent(form), ct);
            if (!resp.IsSuccessStatusCode)
                throw new HttpRequestException($"STS refused the registry token request ({(int)resp.StatusCode}: {await resp.Content.ReadAsStringAsync(ct)}).");
            var token = (await resp.Content.ReadFromJsonAsync<TokenResponse>(ct))!;
            var life = TimeSpan.FromSeconds(token.expires_in);
            _cached = (token.access_token, clock.GetUtcNow() + (life > TimeSpan.FromMinutes(2) ? life - TimeSpan.FromMinutes(1) : life / 2));
            return token.access_token;
        }
        finally { _gate.Release(); }
    }
}
