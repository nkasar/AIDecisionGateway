using System.Text.Json;
using DecisionGateway.Policy;
using StackExchange.Redis;

namespace DecisionGateway.Decision.Api;

/// <summary>
/// Keeps replicas of the decision service on the same policy bundle (P3.7). An admin rollback or forced reload reaches
/// one replica through the load balancer; that replica applies it and tells the others over Redis pub/sub, and each of
/// them applies the same change (and writes it to the audit). New bundles still arrive through each replica's bundle
/// source (polling). Without Redis (one replica) this does nothing.
/// </summary>
public sealed class PolicyFleet(PolicyStore store, ILogger<PolicyFleet> logger, IConnectionMultiplexer? redis = null) : IHostedService
{
    public const string Channel = "dg:policy:fleet";
    private readonly string _node = Guid.NewGuid().ToString("N");

    private sealed record Message(string Node, string Action, string? To, string? Actor, string? Reason);

    public async Task StartAsync(CancellationToken ct)
    {
        if (redis is null) return;
        try { await redis.GetSubscriber().SubscribeAsync(RedisChannel.Literal(Channel), (_, value) => Receive(value)); }
        catch (Exception ex) when (ex is RedisException or TimeoutException)
        {
            logger.LogWarning(ex, "Not subscribed to policy changes from other replicas; rollbacks here stay on this replica");
        }
    }

    public Task StopAsync(CancellationToken ct) => Task.CompletedTask;

    /// <summary>Tells the other replicas to roll back to <paramref name="to"/> (a bundle digest).</summary>
    public void RolledBack(string to, string? actor, string? reason) => Publish(new(_node, "rollback", to, actor, reason));

    /// <summary>Tells the other replicas to reload their bundle source now.</summary>
    public void Reloaded(string? actor) => Publish(new(_node, "reload", null, actor, null));

    private void Publish(Message m)
    {
        if (redis is null) return;
        try { redis.GetSubscriber().Publish(RedisChannel.Literal(Channel), JsonSerializer.Serialize(m), CommandFlags.FireAndForget); }
        catch (Exception ex) when (ex is RedisException or TimeoutException)
        {
            logger.LogError(ex, "Could not tell the other replicas about the policy {Action}; they keep their bundle", m.Action);
        }
    }

    private void Receive(RedisValue value)
    {
        Message? m;
        try { m = JsonSerializer.Deserialize<Message>(value.ToString()); }
        catch (JsonException) { return; }
        if (m is null || m.Node == _node) return;
        var status = store.Status();
        switch (m.Action)
        {
            case "rollback" when status.Active?.Digest == m.To:
                return;   // already there
            case "rollback" when status.Previous?.Digest == m.To:
                store.Rollback(m.Actor, m.Reason);
                return;
            case "rollback":
                logger.LogError("Another replica rolled back to bundle {Digest}, which this replica doesn't have as its previous bundle; staying on {Active}",
                    m.To, status.Active?.Digest);
                return;
            case "reload":
                store.ReloadFromSource(force: true, actor: m.Actor);
                return;
        }
    }
}
