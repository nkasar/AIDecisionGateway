using DecisionGateway.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace DecisionGateway.Registry.Client;

public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="IRegistry"/> and <see cref="IRegistryChangeFeed"/> from <c>Gateway:Registry</c>:
    /// <c>Provider=File</c> (default) reads the git manifests once; <c>Provider=Http</c> follows the registry service live.
    /// A service may register its own <see cref="IRegistryTokenSource"/> first (the STS signs its own token).
    /// </summary>
    public static IServiceCollection AddGatewayRegistry(this IServiceCollection services, IConfiguration configuration)
    {
        services.Configure<RegistryOptions>(configuration.GetSection(RegistryOptions.Section));
        var options = configuration.GetSection(RegistryOptions.Section).Get<RegistryOptions>() ?? new RegistryOptions();
        if (!options.IsHttp)
        {
            services.TryAddSingleton<JsonFileRegistry>();
            services.TryAddSingleton<IRegistry>(sp => sp.GetRequiredService<JsonFileRegistry>());
            services.TryAddSingleton<IRegistryChangeFeed>(sp => sp.GetRequiredService<JsonFileRegistry>());
            return services;
        }

        services.TryAddSingleton(TimeProvider.System);
        services.AddHttpClient(HttpRegistry.HttpClientName);
        services.AddHttpClient(ClientCredentialsRegistryTokenSource.HttpClientName);
        // Polled every few seconds: keep its per-request HttpClient logs out of the way (warnings still show).
        services.AddLogging(b => b
            .AddFilter($"System.Net.Http.HttpClient.{HttpRegistry.HttpClientName}", LogLevel.Warning)
            .AddFilter($"System.Net.Http.HttpClient.{ClientCredentialsRegistryTokenSource.HttpClientName}", LogLevel.Warning));
        services.TryAddSingleton<IRegistryTokenSource, ClientCredentialsRegistryTokenSource>();
        services.TryAddSingleton<HttpRegistry>();
        services.TryAddSingleton<IRegistry>(sp => sp.GetRequiredService<HttpRegistry>());
        services.TryAddSingleton<IRegistryChangeFeed>(sp => sp.GetRequiredService<HttpRegistry>());
        services.AddHostedService<HttpRegistryPoller>();
        services.AddHealthChecks().AddCheck<HttpRegistry>("registry", tags: ["ready"]);
        return services;
    }
}
