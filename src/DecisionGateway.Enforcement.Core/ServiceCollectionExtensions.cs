using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace DecisionGateway.Enforcement.Core;

public static class ServiceCollectionExtensions
{
    public static IServiceCollection AddGatewayEnforcement(this IServiceCollection services, IConfiguration configuration)
    {
        services.Configure<EnforcementOptions>(configuration.GetSection(EnforcementOptions.Section));
        services.TryAddSingleton(TimeProvider.System);
        services.AddHttpClient(nameof(PepTokenProvider));
        services.AddSingleton<PepTokenProvider>(); // caches its token across requests
        services.AddHttpClient<DecisionClient>();
        services.AddHttpClient<OutputCheckClient>();
        services.AddTransient<OutputEnforcer>();
        services.AddHttpClient<ToolTokenClient>();
        services.AddHttpClient<A2aClient>();   // P3.5
        services.AddMetrics();
        services.AddSingleton<EnforcementMetrics>();
        services.AddDpopReplayCache(configuration);
        services.Configure<DpopNonceOptions>(configuration.GetSection(DpopNonceOptions.Section));
        services.AddSingleton<DpopNonces>();
        services.AddSingleton<DpopGuard>();
        services.AddTransient<Enforcer>();
        // Failed tool calls go back to the decision service (P3.6).
        services.AddHttpClient(nameof(ToolFailureReporter));
        services.AddSingleton<ToolFailureReporter>();
        services.AddHostedService(sp => sp.GetRequiredService<ToolFailureReporter>());
        return services;
    }

    /// <summary>
    /// The DPoP replay cache (P3.7): in this process (default), or <c>Gateway:Dpop:ReplayCache</c> = <c>Redis</c>
    /// (<c>ConnectionStrings:redis</c>), shared by every replica, so a proof works once across all of them.
    /// </summary>
    public static IServiceCollection AddDpopReplayCache(this IServiceCollection services, IConfiguration configuration)
    {
        services.TryAddSingleton(TimeProvider.System);
        if ((configuration["Gateway:Dpop:ReplayCache"] ?? "InMemory").Equals("Redis", StringComparison.OrdinalIgnoreCase))
        {
            var connection = configuration.GetConnectionString("redis");
            if (string.IsNullOrWhiteSpace(connection))
                throw new InvalidOperationException("Gateway:Dpop:ReplayCache is Redis but ConnectionStrings:redis is not set.");
            services.TryAddSingleton<DecisionGateway.Abstractions.IDpopReplayCache>(sp =>
            {
                var options = StackExchange.Redis.ConfigurationOptions.Parse(connection);
                options.AbortOnConnectFail = false;   // start without Redis: proofs are checked on this node until it is back
                options.BacklogPolicy = StackExchange.Redis.BacklogPolicy.FailFast;   // and don't hold requests while it is down
                if (!connection.Contains("asyncTimeout", StringComparison.OrdinalIgnoreCase)) options.AsyncTimeout = 1000;   // or frozen
                return new RedisDpopReplayCache(StackExchange.Redis.ConnectionMultiplexer.Connect(options),
                    sp.GetRequiredService<TimeProvider>(), sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<RedisDpopReplayCache>>());
            });
        }
        else
        {
            services.TryAddSingleton<DecisionGateway.Abstractions.IDpopReplayCache>(sp =>
                new DecisionGateway.Abstractions.InMemoryDpopReplayCache(sp.GetRequiredService<TimeProvider>()));
        }
        return services;

    }
}
