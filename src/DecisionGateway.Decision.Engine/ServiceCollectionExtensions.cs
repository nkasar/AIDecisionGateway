using DecisionGateway.Abstractions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace DecisionGateway.Decision.Engine;

public static class ServiceCollectionExtensions
{
    /// <summary>Registers the engine and the Phase 0 stages. Infrastructure (registry, FGA, audit, kill switch) is registered separately.</summary>
    public static IServiceCollection AddDecisionEngine(this IServiceCollection services)
    {
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton<IDecisionStage, KillSwitchStage>();
        services.AddSingleton<IDecisionStage, RequestValidationStage>();
        services.AddSingleton<IDecisionStage, PrincipalStage>();
        services.AddSingleton<IDecisionStage, ScopeStage>();
        services.AddSingleton<IDecisionStage, RelationshipStage>();
        services.AddSingleton<IDecisionStage, ArgumentRuleStage>();
        services.AddSingleton<IDecisionStage, StepUpStage>();
        services.AddSingleton<IDecisionStage, BudgetStage>();
        services.TryAddSingleton<IBudgetStore, InMemoryBudgetStore>();
        services.AddSingleton<IDecisionStage, ApprovalStage>();
        services.AddMetrics();
        services.AddSingleton<DecisionMetrics>();
        services.AddSingleton<IDecisionEngine, DecisionEngine>();
        services.AddSingleton<ToolVisibility>();
        return services;
    }
}
