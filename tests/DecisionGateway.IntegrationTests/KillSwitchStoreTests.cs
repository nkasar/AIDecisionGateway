using DecisionGateway.Abstractions;
using DecisionGateway.Infrastructure;
using DotNet.Testcontainers.Builders;
using DotNet.Testcontainers.Containers;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using StackExchange.Redis;
using Testcontainers.PostgreSql;

namespace DecisionGateway.IntegrationTests;

/// <summary>Kill switches over a real Redis and PostgreSQL, wired as the decision service wires them.</summary>
[Trait("Category", "Integration")]
public sealed class KillSwitchStoreTests : IAsyncLifetime
{
    private PostgreSqlContainer _pg = null!;
    private IContainer _redis = null!;
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly KillSwitchEntry Stop = new(KillSwitchScope.Tool, "kb.search", "incident", "user:bob", DateTimeOffset.UtcNow, Tenancy.Default);

    public async ValueTask InitializeAsync()
    {
        _pg = new PostgreSqlBuilder("postgres:17-alpine").WithDatabase("auditdb").WithUsername("gateway").WithPassword("dev-only-password").Build();
        _redis = new ContainerBuilder("redis:7-alpine").WithPortBinding(6379, true)
            .WithWaitStrategy(Wait.ForUnixContainer().UntilMessageIsLogged("Ready to accept connections")).Build();
        await Task.WhenAll(_pg.StartAsync(), _redis.StartAsync());
    }

    public async ValueTask DisposeAsync()
    {
        await _redis.DisposeAsync();
        await _pg.DisposeAsync();
    }

    private ServiceProvider Replica(string? redis = null) => new ServiceCollection().AddLogging().AddSingleton(TimeProvider.System)
        .AddGatewayInfrastructure(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Gateway:Audit:Provider"] = "Postgres", ["Gateway:KillSwitch:Provider"] = "Redis", ["Gateway:KillSwitch:CacheSeconds"] = "0",
            ["ConnectionStrings:auditdb"] = _pg.GetConnectionString(),
            ["ConnectionStrings:redis"] = redis ?? $"{_redis.Hostname}:{_redis.GetMappedPublicPort(6379)}"
        }).Build()).BuildServiceProvider();

    private static async Task<bool> Stopped(IServiceProvider replica) =>
        await replica.GetRequiredService<IKillSwitch>().FindActiveAsync(Tenancy.Default, "report-bot", "kb.search", Ct) is not null;

    [Fact]
    public async Task Replicas_share_a_switch_that_outlives_Redis_losing_everything()
    {
        await using var a = Replica();
        await using var b = Replica();
        var stopped = await Task.WhenAll(Stopped(a), Stopped(b));   // together: both create the table
        Assert.DoesNotContain(true, stopped);

        await a.GetRequiredService<IKillSwitch>().ActivateAsync(Stop, Ct);
        Assert.True(await Stopped(b));
        Assert.Equal(Stop.Reason, Assert.Single(await b.GetRequiredService<IKillSwitch>().ListAsync(Ct)).Reason);

        var db = a.GetRequiredService<IConnectionMultiplexer>().GetDatabase();
        Assert.Equal(0, (await _redis.ExecAsync(["redis-cli", "FLUSHALL"], Ct)).ExitCode);
        Assert.True(await Stopped(b));
        await using (var fresh = Replica()) Assert.True(await Stopped(fresh));
        for (var i = 0; i < 100 && await db.HashLengthAsync("dg:killswitch") == 0; i++) { await Stopped(b); await Task.Delay(50, Ct); }
        Assert.Equal(1, await db.HashLengthAsync("dg:killswitch"));

        Assert.True(await b.GetRequiredService<IKillSwitch>().DeactivateAsync(KillSwitchScope.Tool, "kb.search", Tenancy.Default, Ct));
        Assert.False(await Stopped(a));
        await using (var fresh = Replica()) Assert.False(await Stopped(fresh));
        Assert.False(await b.GetRequiredService<IKillSwitch>().DeactivateAsync(KillSwitchScope.Tool, "kb.search", Tenancy.Default, Ct));
    }

    [Fact]
    public async Task With_Redis_down_a_switch_still_engages_and_starts_with_a_new_replica_but_is_not_released()
    {
        const string dead = "127.0.0.1:1,connectTimeout=200";
        await using var a = Replica(dead);
        await a.GetRequiredService<IKillSwitch>().ActivateAsync(Stop, Ct);
        await using var fresh = Replica(dead);
        Assert.True(await Stopped(fresh));
        await Assert.ThrowsAnyAsync<Exception>(async () =>
            await fresh.GetRequiredService<IKillSwitch>().DeactivateAsync(KillSwitchScope.Tool, "kb.search", Tenancy.Default, Ct));
        await using var again = Replica();
        Assert.True(await Stopped(again));
    }
}
