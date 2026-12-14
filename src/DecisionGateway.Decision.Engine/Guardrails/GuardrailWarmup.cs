using DecisionGateway.Abstractions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace DecisionGateway.Decision.Engine.Guardrails;

/// <summary>
/// At start-up, creates the guardrail providers (each warms itself up) and compiles the schemas the registry's tools
/// declare, so the first calls after a deployment don't run out of their time budget. A registry that isn't reachable
/// yet only means those schemas compile on first use, in about a millisecond each.
/// </summary>
public sealed class GuardrailWarmup(IEnumerable<IGuardrailProvider> providers, IRegistry registry, ILogger<GuardrailWarmup> logger) : IHostedService
{
    public async Task StartAsync(CancellationToken ct)
    {
        var names = providers.Select(p => p.Name).ToList();
        foreach (var provider in providers.OfType<IGuardrailWarmup>())
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(TimeSpan.FromSeconds(30));
            try { await provider.WarmUpAsync(limit.Token); }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                logger.LogWarning("Guardrail {Provider} did not warm up ({Error}); its first calls may time out", ((IGuardrailProvider)provider).Name, ex.Message);
            }
        }
        try
        {
            var schemas = 0;
            foreach (var tool in await registry.ListToolsAsync(ct))
                foreach (var use in (tool.Guardrails is { } g ? g.Input.Concat(g.Output) : []).Where(u => u.Provider == GuardrailProviders.Schema))
                    if (use.Settings is { } s && s.TryGetProperty("schema", out var schema))
                    {
                        try { SchemaGuardrail.Compile(schema); schemas++; }
                        catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogWarning("Schema guardrail of {Tool} does not compile: {Error}", tool.Id, ex.Message); }
                    }
            logger.LogInformation("Guardrails ready: {Providers}; {Schemas} tool schemas compiled", string.Join(", ", names), schemas);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogInformation("Guardrails ready: {Providers}; tool schemas compile on first use ({Error})", string.Join(", ", names), ex.Message);
        }
    }

    public Task StopAsync(CancellationToken ct) => Task.CompletedTask;
}
