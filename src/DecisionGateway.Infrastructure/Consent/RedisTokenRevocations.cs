using DecisionGateway.Abstractions;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace DecisionGateway.Infrastructure.Consent;

/// <summary>
/// Revoked tokens in Redis, shared by every decision service node (P2.6): one key per user and agent holding the
/// revocation time, expiring once every token issued before it would have expired anyway.
/// </summary>
/// <remarks>Each tenant's keys start with its <see cref="Tenancy.KeyPrefix"/> (P3.9).</remarks>
public sealed class RedisTokenRevocations(IConnectionMultiplexer redis, IOptions<ConsentOptions> options, string tenant = Tenancy.Default) : ITokenRevocations
{
    private RedisKey Key(string user, string agent) => $"dg:revoked:{Tenancy.KeyPrefix(tenant)}{user}|{agent}";

    public ITokenRevocations ForTenant(string other) => other == tenant ? this : new RedisTokenRevocations(redis, options, other);

    public async ValueTask RevokeAsync(string user, string agent, DateTimeOffset before, CancellationToken ct = default)
    {
        var db = redis.GetDatabase();
        var key = Key(user, agent);
        // Keep the later of two revocations.
        var current = await db.StringGetAsync(key);
        if (current.HasValue && long.TryParse((string?)current, out var old) && old >= before.ToUnixTimeSeconds()) return;
        await db.StringSetAsync(key, before.ToUnixTimeSeconds(), TimeSpan.FromSeconds(options.Value.RevokedTokenSeconds));
    }

    public async ValueTask<DateTimeOffset?> RevokedBeforeAsync(string user, string agent, CancellationToken ct = default)
    {
        var value = await redis.GetDatabase().StringGetAsync(Key(user, agent));
        return value.HasValue && long.TryParse((string?)value, out var s) ? DateTimeOffset.FromUnixTimeSeconds(s) : null;
    }
}
