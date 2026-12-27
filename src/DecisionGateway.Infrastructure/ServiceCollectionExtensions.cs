using DecisionGateway.Abstractions;
using DecisionGateway.Infrastructure.Audit;
using DecisionGateway.Infrastructure.KillSwitch;
using DecisionGateway.Registry.Client;
using Microsoft.Extensions.Caching.StackExchangeRedis;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Npgsql;
using StackExchange.Redis;

namespace DecisionGateway.Infrastructure;

public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Registry (<c>Gateway:Registry:Provider</c> = <c>File</c> | <c>Http</c>), audit store, kill switch and caching, each with an in-memory and a durable provider:
    /// <list type="bullet">
    /// <item><c>Gateway:Audit:Provider</c> = <c>InMemory</c> (default) | <c>Postgres</c> (needs <c>ConnectionStrings:auditdb</c>)</item>
    /// <item><c>Gateway:KillSwitch:Provider</c> = <c>InMemory</c> (default) | <c>Redis</c> (needs <c>ConnectionStrings:redis</c>; also kept in PostgreSQL when the audit is)</item>
    /// <item><c>Gateway:Budget:Provider</c> = <c>InMemory</c> (default) | <c>Redis</c> (needs <c>ConnectionStrings:redis</c>)</item>
    /// <item><c>Gateway:RunLedger:Provider</c> = <c>InMemory</c> (default) | <c>Redis</c> (needs <c>ConnectionStrings:redis</c>)</item>
    /// <item>HybridCache always has an in-process L1; Redis becomes its L2 when <c>ConnectionStrings:redis</c> is set.</item>
    /// </list>
    /// </summary>
    public static IServiceCollection AddGatewayInfrastructure(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddGatewayRegistry(configuration);
        services.AddMetrics();
        services.AddHostedService(sp => new DependencyMonitor(sp.GetServices<DependencyProbe>(), sp.GetRequiredService<ILogger<DependencyMonitor>>(),
            sp.GetRequiredService<System.Diagnostics.Metrics.IMeterFactory>()));

        var redisConnection = configuration.GetConnectionString("redis");
        if (!string.IsNullOrWhiteSpace(redisConnection))
        {
            services.AddSingleton<IConnectionMultiplexer>(_ =>
            {
                var options = ConfigurationOptions.Parse(redisConnection);
                options.AbortOnConnectFail = false; // keep starting; kill switch falls back to last known state
                // P3.7: while Redis is down, fail at once (each caller fails open or closed per tier) instead of
                // queuing commands for up to 5 s, which would hold every decision.
                options.BacklogPolicy = BacklogPolicy.FailFast;
                // A frozen Redis (connected, no answers) costs a decision several of these: 5 s each by default is too
                // long. After a few, the client drops the connection and fails at once, as when Redis is down.
                if (!redisConnection.Contains("asyncTimeout", StringComparison.OrdinalIgnoreCase)) options.AsyncTimeout = 1000;
                return ConnectionMultiplexer.Connect(options);
            });
            services.AddSingleton(sp => new DependencyProbe("redis", _ => sp.GetRequiredService<IConnectionMultiplexer>().GetDatabase().PingAsync()));
            // Redis as HybridCache L2, sharing the one multiplexer.
            services.AddStackExchangeRedisCache(o => o.InstanceName = "dg:cache:");
            services.AddOptions<RedisCacheOptions>()
                .Configure<IConnectionMultiplexer>((o, mux) => o.ConnectionMultiplexerFactory = () => Task.FromResult(mux));
        }
        services.AddHybridCache(o =>
        {
            o.DefaultEntryOptions = new() { Expiration = TimeSpan.FromSeconds(30), LocalCacheExpiration = TimeSpan.FromSeconds(30) };
        });

        // ---- Audit ----
        var auditProvider = configuration["Gateway:Audit:Provider"] ?? "InMemory";
        if (auditProvider.Equals("Postgres", StringComparison.OrdinalIgnoreCase))
        {
            var cs = configuration.GetConnectionString("auditdb")
                     ?? throw new InvalidOperationException("Gateway:Audit:Provider is Postgres but ConnectionStrings:auditdb is not set.");
            services.AddSingleton(_ => NpgsqlDataSource.Create(cs));
            services.AddSingleton(sp => new DependencyProbe("postgres", async ct =>
            {
                await using var ask = sp.GetRequiredService<NpgsqlDataSource>().CreateCommand("SELECT 1");
                await ask.ExecuteScalarAsync(ct);
            }));
            services.AddSingleton<PostgresAuditSink>();
            services.AddSingleton<IAuditSink>(sp => sp.GetRequiredService<PostgresAuditSink>());
            services.AddSingleton<IHostedService>(sp => sp.GetRequiredService<PostgresAuditSink>());
            services.AddSingleton<IAuditStatistics, PostgresAuditStatistics>();
            services.AddSingleton<IAuditFeed>(sp => sp.GetRequiredService<PostgresAuditSink>());
        }
        else
        {
            services.AddSingleton(_ => new InMemoryAuditSink(configuration.GetValue("Gateway:Audit:InMemoryCapacity", 10_000)));
            services.AddSingleton<IAuditSink>(sp => sp.GetRequiredService<InMemoryAuditSink>());
            services.AddSingleton<IAuditStatistics>(sp => sp.GetRequiredService<InMemoryAuditSink>());
            services.AddSingleton<IAuditFeed>(sp => sp.GetRequiredService<InMemoryAuditSink>());
        }

        // ---- Kill switch ----
        services.Configure<KillSwitchOptions>(configuration.GetSection(KillSwitchOptions.Section));
        var ksProvider = configuration["Gateway:KillSwitch:Provider"] ?? "InMemory";
        if (ksProvider.Equals("Redis", StringComparison.OrdinalIgnoreCase))
        {
            if (string.IsNullOrWhiteSpace(redisConnection))
                throw new InvalidOperationException("Gateway:KillSwitch:Provider is Redis but ConnectionStrings:redis is not set.");
            // Kept in PostgreSQL next to the audit, when that is there: Redis alone can lose an engaged switch in a crash.
            services.AddSingleton(sp => new SharedKillSwitch(new RedisKillSwitchStore(sp.GetRequiredService<IConnectionMultiplexer>()),
                sp.GetService<NpgsqlDataSource>() is { } db ? new PostgresKillSwitchStore(db) : null,
                sp.GetRequiredService<IOptions<KillSwitchOptions>>(), sp.GetRequiredService<ILogger<SharedKillSwitch>>()));
            services.AddSingleton<IKillSwitch>(sp => sp.GetRequiredService<SharedKillSwitch>());
            services.AddSingleton<IHostedService>(sp => sp.GetRequiredService<SharedKillSwitch>());
            // Revoked tokens (P2.6) live where kill switches do, so every node refuses them.
            services.AddSingleton<ITokenRevocations, DecisionGateway.Infrastructure.Consent.RedisTokenRevocations>();
        }
        else
        {
            services.AddSingleton<IKillSwitch, InMemoryKillSwitch>();
        }

        // ---- Budgets (P2.4) ----  InMemory (default, registered by the engine) | Redis: shared by every PDP node.
        var budgetProvider = configuration["Gateway:Budget:Provider"] ?? "InMemory";
        if (budgetProvider.Equals("Redis", StringComparison.OrdinalIgnoreCase))
        {
            if (string.IsNullOrWhiteSpace(redisConnection))
                throw new InvalidOperationException("Gateway:Budget:Provider is Redis but ConnectionStrings:redis is not set.");
            services.AddSingleton<IBudgetStore, DecisionGateway.Infrastructure.Budgets.RedisBudgetStore>();
            services.AddSingleton<ITotalStore, DecisionGateway.Infrastructure.Budgets.RedisTotalStore>();
        }

        // ---- Run ledger (P3.4) ----  InMemory (default, registered by the engine) | Redis: taint seen by every PDP node.
        if ((configuration["Gateway:RunLedger:Provider"] ?? "InMemory").Equals("Redis", StringComparison.OrdinalIgnoreCase))
        {
            if (string.IsNullOrWhiteSpace(redisConnection))
                throw new InvalidOperationException("Gateway:RunLedger:Provider is Redis but ConnectionStrings:redis is not set.");
            services.AddSingleton<IRunLedger, DecisionGateway.Infrastructure.Budgets.RedisRunLedger>();
        }
        // ---- Risk (P3.6) ----  counters: InMemory (default, registered by the engine) | Redis: one view for every PDP node.
        if ((configuration["Gateway:Risk:Provider"] ?? "InMemory").Equals("Redis", StringComparison.OrdinalIgnoreCase))
        {
            if (string.IsNullOrWhiteSpace(redisConnection))
                throw new InvalidOperationException("Gateway:Risk:Provider is Redis but ConnectionStrings:redis is not set.");
            services.AddSingleton<IRiskCounters, DecisionGateway.Infrastructure.Risk.RedisRiskCounters>();
        }
        // Owners hear about limits at 80% and error storms by email (logged only without Gateway:Alerts:SmtpHost).
        services.Configure<DecisionGateway.Infrastructure.Risk.OwnerAlertOptions>(configuration.GetSection(DecisionGateway.Infrastructure.Risk.OwnerAlertOptions.Section));
        services.AddSingleton<DecisionGateway.Infrastructure.Risk.EmailOwnerAlerts>();
        services.AddSingleton<IOwnerAlerts>(sp => sp.GetRequiredService<DecisionGateway.Infrastructure.Risk.EmailOwnerAlerts>());
        services.AddSingleton<IHostedService>(sp => sp.GetRequiredService<DecisionGateway.Infrastructure.Risk.EmailOwnerAlerts>());
        return services;
    }
}
