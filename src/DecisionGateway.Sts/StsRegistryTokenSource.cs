using DecisionGateway.Registry.Client;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Sts;

/// <summary>The STS reads the registry with a token it signs itself (no client secret to manage).</summary>
public sealed class StsRegistryTokenSource(IServiceProvider services, IOptions<RegistryOptions> options, TimeProvider clock) : IRegistryTokenSource
{
    private (string Token, DateTimeOffset Expires)? _cached;

    public Task<string> GetTokenAsync(CancellationToken ct)
    {
        if (_cached is { } c && c.Expires > clock.GetUtcNow()) return Task.FromResult(c.Token);
        // Resolved lazily: TokenService itself depends on the registry.
        var token = services.GetRequiredService<TokenService>().SelfToken(options.Value.Audience, options.Value.Scope);
        _cached = (token.AccessToken, clock.GetUtcNow().AddSeconds(token.ExpiresIn / 2.0));
        return Task.FromResult(token.AccessToken);
    }

    public void Invalidate() => _cached = null;
}
