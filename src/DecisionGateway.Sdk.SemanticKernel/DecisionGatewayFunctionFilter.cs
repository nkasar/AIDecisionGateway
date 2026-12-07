using Microsoft.Extensions.DependencyInjection;
using Microsoft.SemanticKernel;

namespace DecisionGateway.Sdk.SemanticKernel;

/// <summary>Which kernel functions are gateway tools, by <c>Plugin.Function</c> or plain function name.</summary>
public sealed class DecisionGatewayKernelOptions
{
    public Dictionary<string, GatewayToolBinding> Tools { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The gateway decides calls to this function in-process, before it runs.</summary>
    public DecisionGatewayKernelOptions EnforceInProcess(string function, string toolId)
    {
        Tools[function] = new GatewayToolBinding(toolId, GatewayEnforcement.InProcess);
        return this;
    }

    /// <summary>This function calls a gateway proxy, which enforces; its refusals become outcomes.</summary>
    public DecisionGatewayKernelOptions ViaGatewayProxy(string function, string toolId)
    {
        Tools[function] = new GatewayToolBinding(toolId, GatewayEnforcement.Proxy);
        return this;
    }

    internal GatewayToolBinding? Resolve(KernelFunction f) =>
        f.PluginName is { } plugin && Tools.TryGetValue($"{plugin}.{f.Name}", out var b) ? b
        : Tools.GetValueOrDefault(f.Name);
}

/// <summary>
/// Semantic Kernel filter for the decision gateway. As an <see cref="IFunctionInvocationFilter"/> it decides
/// in-process tools before they run and turns gateway refusals into structured results
/// (<c>pending_approval</c>, <c>denied</c>, ...) instead of exceptions. As an
/// <see cref="IAutoFunctionInvocationFilter"/> it sends the model's tool call id as the idempotency key.
/// </summary>
public sealed class DecisionGatewayFunctionFilter(GatewayToolGuard guard, DecisionGatewayKernelOptions options)
    : IFunctionInvocationFilter, IAutoFunctionInvocationFilter
{
    public async Task OnFunctionInvocationAsync(FunctionInvocationContext context, Func<FunctionInvocationContext, Task> next)
    {
        var function = context.Function;
        var binding = options.Resolve(function);
        var ranNext = false;
        var value = await guard.InvokeAsync(
            function.Name, binding, context.Arguments, callId: null,
            async _ =>
            {
                ranNext = true;
                await next(context);
                return context.Result.GetValue<object>();
            },
            context.CancellationToken);

        // Replace the result only when the gateway turned it into an outcome (or the function never ran).
        if (!ranNext || !ReferenceEquals(value, context.Result.GetValue<object>()))
            context.Result = new FunctionResult(function, value);
    }

    public async Task OnAutoFunctionInvocationAsync(AutoFunctionInvocationContext context, Func<AutoFunctionInvocationContext, Task> next)
    {
        if (GatewayCall.IdempotencyKey is null && !string.IsNullOrEmpty(context.ToolCallId))
        {
            using var _ = GatewayCall.WithIdempotencyKey(GatewayCall.KeyFrom(context.ToolCallId));
            await next(context);
        }
        else
        {
            await next(context);
        }
    }
}

public static class DecisionGatewayKernelExtensions
{
    /// <summary>Adds the decision gateway filter to a kernel builder.</summary>
    public static IKernelBuilder AddDecisionGateway(this IKernelBuilder builder, GatewayAgentClient gateway, Action<DecisionGatewayKernelOptions> configure)
    {
        var options = new DecisionGatewayKernelOptions();
        configure(options);
        var filter = new DecisionGatewayFunctionFilter(new GatewayToolGuard(gateway), options);
        builder.Services.AddSingleton<IFunctionInvocationFilter>(filter);
        builder.Services.AddSingleton<IAutoFunctionInvocationFilter>(filter);
        return builder;
    }

    /// <summary>Adds the decision gateway filter to an existing kernel.</summary>
    public static Kernel UseDecisionGateway(this Kernel kernel, GatewayAgentClient gateway, Action<DecisionGatewayKernelOptions> configure)
    {
        var options = new DecisionGatewayKernelOptions();
        configure(options);
        var filter = new DecisionGatewayFunctionFilter(new GatewayToolGuard(gateway), options);
        kernel.FunctionInvocationFilters.Add(filter);
        kernel.AutoFunctionInvocationFilters.Add(filter);
        return kernel;
    }
}
