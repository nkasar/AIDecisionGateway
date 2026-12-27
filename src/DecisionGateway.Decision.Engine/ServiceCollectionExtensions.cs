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
        services.AddSingleton<IDecisionStage, Guardrails.GuardrailsStage>();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IGuardrailProvider, Guardrails.SchemaGuardrail>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IGuardrailProvider, Guardrails.SecretsGuardrail>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IGuardrailProvider, Guardrails.EgressGuardrail>());
        services.AddHostedService<Guardrails.GuardrailWarmup>();
        // Output checks (P3.4) and the run ledger they taint, read by the Policy stage.
        services.AddSingleton<Guardrails.OutputGuard>();
        services.AddOptions<RunLedgerOptions>().BindConfiguration(RunLedgerOptions.Section);
        services.TryAddSingleton<IRunLedger, InMemoryRunLedger>();
        services.AddSingleton<RunReports>();
        // RAG filtering (P3.8).
        services.AddOptions<FilterOptions>().BindConfiguration(FilterOptions.Section);
        services.AddSingleton<ObjectFilter>();
        services.AddOptions<A2aLimitOptions>().BindConfiguration(A2aLimitOptions.Section);   // P3.5
        services.AddSingleton<A2aGate>();
        services.AddSingleton<IDecisionStage, StepUpStage>();
        services.AddOptions<TenantLimitOptions>().BindConfiguration(TenantLimitOptions.Section);
        services.AddSingleton<IDecisionStage, BudgetStage>();
        services.TryAddSingleton<IBudgetStore, InMemoryBudgetStore>();
        services.AddSingleton<IDecisionStage, TotalsStage>();
        services.TryAddSingleton<ITotalStore, InMemoryTotalStore>();
        services.TryAddSingleton<ITokenRevocations, InMemoryTokenRevocations>();
        services.AddSingleton<IDecisionStage, ApprovalStage>();
        // Risk scoring, baselines and error storms (P3.6).
        services.AddOptions<Risk.RiskOptions>().BindConfiguration(Risk.RiskOptions.Section);
        services.TryAddSingleton<IRiskCounters, Risk.InMemoryRiskCounters>();
        services.AddSingleton<Risk.RiskBaselines>();
        services.AddSingleton<Risk.RiskBaselineRefresher>();
        services.AddHostedService(sp => sp.GetRequiredService<Risk.RiskBaselineRefresher>());
        services.AddSingleton<Risk.RiskMonitor>();
        services.AddSingleton<IDecisionStage, Risk.RiskStage>();
        services.AddMetrics();
        services.AddSingleton<DecisionMetrics>();
        // After the audit store's own service, so it stops first and can still write what waits.
        services.AddOptions<AuditBacklogOptions>().BindConfiguration(AuditBacklogOptions.Section);
        services.AddSingleton<AuditBacklog>();
        services.AddHostedService(sp => sp.GetRequiredService<AuditBacklog>());
        services.AddOptions<AuditChainMonitorOptions>().BindConfiguration(AuditChainMonitorOptions.Section);
        services.AddHostedService<AuditChainMonitor>();
        services.AddOptions<DecisionLimitOptions>().BindConfiguration(DecisionLimitOptions.Section)
            .Validate(o => o.LimitSeconds is >= 1 and <= 60, "Gateway:Decision:LimitSeconds must be between 1 and 60.").ValidateOnStart();
        services.AddSingleton<IDecisionEngine, DecisionEngine>();
        services.AddSingleton<ToolVisibility>();
        return services;
    }

    /// <summary>Adds the Policy stage (P2.7). Needs an <see cref="IPolicyEngine"/>, e.g. the Cedar store.</summary>
    public static IServiceCollection AddPolicyStage(this IServiceCollection services, Action<BusinessHoursOptions>? hours = null)
    {
        var options = services.AddOptions<BusinessHoursOptions>();
        if (hours is not null) options.Configure(hours);
        // A time zone this machine doesn't know would make every policy decision fail (closed): refuse to start instead.
        options.Validate(o =>
            {
                try { o.Zone(); return o.Start is >= 0 and <= 23 && o.End is >= 1 and <= 24 && o.Start < o.End; }
                catch (TimeZoneNotFoundException) { return false; }
            }, "Gateway:Policy:BusinessHours needs a time zone this machine knows (UTC needs no time-zone data) and 0 <= Start < End <= 24.")
            .ValidateOnStart();
        services.AddSingleton<IDecisionStage, PolicyStage>();
        services.AddSingleton<Guardrails.PolicyDecidesGuardrailFlags>();
        return services;
    }
}
