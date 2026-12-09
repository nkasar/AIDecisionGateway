using DecisionGateway.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace DecisionGateway.Approvals.Client;

public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="IApprovalGateway"/> when <c>Gateway:Approvals:Url</c> is set. Without it nothing is
    /// registered: a call that needs approval is stopped, and grants are refused (fail closed).
    /// </summary>
    public static IServiceCollection AddGatewayApprovals(this IServiceCollection services, IConfiguration configuration)
    {
        var section = configuration.GetSection(ApprovalsOptions.Section);
        services.Configure<ApprovalsOptions>(section);
        if (!(section.Get<ApprovalsOptions>()?.IsConfigured ?? false)) return services;

        services.TryAddSingleton(TimeProvider.System);
        services.AddHttpClient(HttpApprovalGateway.HttpClientName);
        services.AddHttpClient(ClientCredentialsApprovalTokenSource.HttpClientName);
        services.TryAddSingleton<IApprovalTokenSource, ClientCredentialsApprovalTokenSource>();
        services.TryAddSingleton<IApprovalGateway, HttpApprovalGateway>();
        return services;
    }
}
