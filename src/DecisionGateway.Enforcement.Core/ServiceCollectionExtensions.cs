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
        services.AddMetrics();
        services.AddSingleton<EnforcementMetrics>();
        services.TryAddSingleton<DecisionGateway.Abstractions.IDpopReplayCache>(sp =>
            new DecisionGateway.Abstractions.InMemoryDpopReplayCache(sp.GetRequiredService<TimeProvider>()));
        services.AddSingleton<DpopGuard>();
        services.AddTransient<Enforcer>();
        return services;
    }
}
