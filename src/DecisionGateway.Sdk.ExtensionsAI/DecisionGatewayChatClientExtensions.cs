using Microsoft.Extensions.AI;
using Microsoft.Extensions.Logging;

namespace DecisionGateway.Sdk.ExtensionsAI;

/// <summary>An <see cref="AIFunction"/> bound to a gateway tool id (see <see cref="GatewayTools"/>).</summary>
public sealed class GatewayToolFunction(AIFunction inner, GatewayToolBinding binding) : DelegatingAIFunction(inner)
{
    public GatewayToolBinding Binding { get; } = binding;

    public override object? GetService(Type serviceType, object? serviceKey = null) =>
        serviceKey is null && serviceType == typeof(GatewayToolBinding) ? Binding : base.GetService(serviceType, serviceKey);
}

public static class GatewayTools
{
    /// <summary>
    /// A function the agent runs itself, with no gateway proxy in front: the gateway decides every call
    /// in-process before the function runs (and it does not run unless permitted).
    /// </summary>
    public static AIFunction EnforcedInProcess(this AIFunction function, string toolId) =>
        new GatewayToolFunction(function, new GatewayToolBinding(toolId, GatewayEnforcement.InProcess));

    /// <summary>A function that calls a tool through a gateway proxy, which enforces; refusals become outcomes.</summary>
    public static AIFunction ViaGatewayProxy(this AIFunction function, string toolId) =>
        new GatewayToolFunction(function, new GatewayToolBinding(toolId, GatewayEnforcement.Proxy));
}

/// <summary>Runs each function call the model makes through a <see cref="GatewayToolGuard"/>.</summary>
public sealed class DecisionGatewayFunctionInvoker(GatewayToolGuard guard)
{
    public async ValueTask<object?> InvokeAsync(FunctionInvocationContext context, CancellationToken ct)
    {
        var function = context.Function;
        return await guard.InvokeAsync(
            function.Name,
            function.GetService<GatewayToolBinding>(),
            context.Arguments,
            context.CallContent.CallId,
            async token => await function.InvokeAsync(context.Arguments, token),
            ct);
    }
}

public static class DecisionGatewayChatClientExtensions
{
    /// <summary>
    /// Adds function invocation with the decision gateway in the loop:
    /// <list type="bullet">
    /// <item>functions marked <see cref="GatewayTools.EnforcedInProcess"/> are decided before they run;</item>
    /// <item>refusals from the gateway proxies (MCP or HTTP) become structured results: <c>pending_approval</c>
    /// for RequireApproval, <c>denied</c> for Deny, <c>step_up_required</c>, or <c>not_executed</c>, each with
    /// guidance the model can explain to the user;</item>
    /// <item>the model's tool call id is sent as the <c>Idempotency-Key</c>, so retries are recognised.</item>
    /// </list>
    /// Use it instead of <c>UseFunctionInvocation()</c>; <paramref name="configure"/> still sets its options.
    /// </summary>
    public static ChatClientBuilder UseDecisionGateway(this ChatClientBuilder builder, GatewayAgentClient gateway,
        ILoggerFactory? loggerFactory = null, Action<FunctionInvokingChatClient>? configure = null) =>
        builder.UseDecisionGateway(new GatewayToolGuard(gateway), loggerFactory, configure);

    public static ChatClientBuilder UseDecisionGateway(this ChatClientBuilder builder, GatewayToolGuard guard,
        ILoggerFactory? loggerFactory = null, Action<FunctionInvokingChatClient>? configure = null)
    {
        var invoker = new DecisionGatewayFunctionInvoker(guard);
        return builder.UseFunctionInvocation(loggerFactory, client =>
        {
            client.FunctionInvoker = invoker.InvokeAsync;
            configure?.Invoke(client);
        });
    }
}
