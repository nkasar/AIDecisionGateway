using DecisionGateway.Abstractions;
using Microsoft.Extensions.Caching.Hybrid;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using OpenFga.Sdk.Client;

namespace DecisionGateway.Decision.Fga;

public static class ServiceCollectionExtensions
{
    /// <summary>OpenFGA authorizer wrapped in a HybridCache decorator, plus the startup bootstrapper.</summary>
    public static IServiceCollection AddOpenFga(this IServiceCollection services, IConfiguration configuration)
    {
        services.Configure<OpenFgaOptions>(configuration.GetSection(OpenFgaOptions.Section));
        services.AddSingleton<FgaState>();
        services.AddSingleton(sp =>
        {
            var o = sp.GetRequiredService<IOptions<OpenFgaOptions>>().Value;
            return new OpenFgaClient(new ClientConfiguration { ApiUrl = o.ApiUrl });
        });
        services.AddSingleton<OpenFgaAuthorizer>();
        services.AddSingleton<FgaCacheInvalidator>();
        services.AddMetrics();
        services.AddSingleton<FgaMetrics>();
        services.AddSingleton<IFgaAuthorizer>(sp => new CachingFgaAuthorizer(
            sp.GetRequiredService<OpenFgaAuthorizer>(),
            sp.GetRequiredService<HybridCache>(),
            sp.GetRequiredService<FgaState>(),
            sp.GetRequiredService<IOptions<OpenFgaOptions>>(),
            sp.GetRequiredService<FgaMetrics>(),
            sp.GetRequiredService<FgaCacheInvalidator>()));
        services.AddSingleton<GrantSync>();
        services.AddSingleton<IConsentStore, FgaConsentStore>();
        services.AddHostedService<OpenFgaBootstrapper>();
        services.AddHostedService<RegistryGrantSyncService>();
        return services;
    }
}
