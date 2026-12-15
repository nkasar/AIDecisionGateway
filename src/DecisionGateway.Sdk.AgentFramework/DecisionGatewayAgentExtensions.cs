using System.Runtime.CompilerServices;
using System.Text.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.Sdk.ExtensionsAI;
using Microsoft.Agents.AI;
using Microsoft.Extensions.AI;

namespace DecisionGateway.Sdk.AgentFramework;

/// <summary>
/// A tool call the gateway is holding until a person approves it (RequireApproval), read from an agent's
/// response or session history. It did not run. Once the approval is decided, send
/// <see cref="CreateResumeMessage"/> to the same session: the agent then runs the call with the grant (or reports
/// the rejection) and carries on.
/// </summary>
public sealed record GatewayApprovalRequest(
    string ApprovalId,
    string ToolId,
    string FunctionName,
    string CallId,
    IReadOnlyDictionary<string, JsonElement> Arguments,
    string? DecisionId,
    string Message)
{
    /// <summary>
    /// The message that resumes the held call. It only names the approval: whether it was approved is read
    /// from the gateway when the message is processed, never taken from the message itself.
    /// </summary>
    public ChatMessage CreateResumeMessage() => new(ChatRole.User, [new GatewayApprovalResumeContent(this)]);
}

/// <summary>
/// Asks <see cref="DecisionGatewayAgentExtensions.UseDecisionGateway(AIAgentBuilder, GatewayAgentClient, IEnumerable{AITool}?)"/>
/// to resume a held call. It is replaced before the agent sees it, so it never reaches the model or the session history.
/// </summary>
public sealed class GatewayApprovalResumeContent(GatewayApprovalRequest request) : AIContent
{
    public GatewayApprovalRequest Request { get; } = request;
}

/// <summary>The approval for a held call has not been decided yet, so the call can't be resumed.</summary>
public sealed class GatewayApprovalPendingException(GatewayApprovalRequest request)
    : InvalidOperationException($"Approval {request.ApprovalId} for {request.ToolId} is still pending; resume once a person has decided it.")
{
    public GatewayApprovalRequest Request { get; } = request;
}

public static class DecisionGatewayAgentExtensions
{
    /// <summary>Suffix of the call id under which a resumed call is recorded in the session.</summary>
    public const string ResumedCallSuffix = ".approved";

    /// <summary>
    /// Puts the decision gateway in a Microsoft Agent Framework agent (a <see cref="ChatClientAgent"/> or one built on it):
    /// <list type="bullet">
    /// <item>every function call runs through the gateway, as with <c>UseDecisionGateway()</c> on a chat client:
    /// functions marked <see cref="GatewayTools.EnforcedInProcess"/> are decided before they run, and refusals from the
    /// gateway proxies become structured results the model can explain;</item>
    /// <item>the model's call id is the call's idempotency key;</item>
    /// <item>a call held for approval pauses: read it with <see cref="GetGatewayApprovalRequests(AgentResponse)"/>, keep the
    /// session (it can be serialized), and once the approval is decided send <see cref="GatewayApprovalRequest.CreateResumeMessage"/>.
    /// The call then runs once with the signed grant, as the same call, or the model is told who rejected it.</item>
    /// </list>
    /// <paramref name="tools"/> is needed only if the agent's tools can't be read from it (anything but a <see cref="ChatClientAgent"/>,
    /// or tools passed per run): resuming looks the held function up by name.
    /// </summary>
    public static AIAgentBuilder UseDecisionGateway(this AIAgentBuilder builder, GatewayAgentClient gateway, IEnumerable<AITool>? tools = null) =>
        builder.UseDecisionGateway(new GatewayToolGuard(gateway), gateway, tools);

    public static AIAgentBuilder UseDecisionGateway(this AIAgentBuilder builder, GatewayToolGuard guard, GatewayAgentClient gateway, IEnumerable<AITool>? tools = null)
    {
        var resumer = new GatewayApprovalResumer(guard, gateway, tools?.ToList() ?? []);
        return builder
            .Use(resumer.RunAsync, resumer.RunStreamingAsync)
            .Use(async (agent, context, next, ct) => await guard.InvokeAsync(
                context.Function.Name,
                context.Function.GetService<GatewayToolBinding>(),
                context.Arguments,
                context.CallContent.CallId,
                async token => await next(context, token),
                ct));
    }

    /// <summary>The calls in this response that the gateway is holding for approval.</summary>
    public static IReadOnlyList<GatewayApprovalRequest> GetGatewayApprovalRequests(this AgentResponse response) =>
        response.Messages.GetGatewayApprovalRequests();

    /// <summary>
    /// The calls held for approval in these messages (e.g. a session's history) that have not been resumed yet.
    /// </summary>
    public static IReadOnlyList<GatewayApprovalRequest> GetGatewayApprovalRequests(this IEnumerable<ChatMessage> messages)
    {
        var contents = messages.SelectMany(m => m.Contents).ToList();
        var calls = contents.OfType<FunctionCallContent>().GroupBy(c => c.CallId).ToDictionary(g => g.Key, g => g.Last());
        var held = new List<GatewayApprovalRequest>();
        foreach (var result in contents.OfType<FunctionResultContent>())
        {
            if (!GatewayToolOutcome.TryRead(result.Result, out var o) || o.Status != GatewayToolOutcome.PendingApproval
                || o.ApprovalId is not { } approvalId || !calls.TryGetValue(result.CallId, out var call)
                || calls.ContainsKey(result.CallId + ResumedCallSuffix))
                continue;
            held.Add(new GatewayApprovalRequest(approvalId, o.Tool, call.Name, call.CallId,
                GatewayToolGuardArguments.ToJson(call.Arguments), o.DecisionId, o.Message));
        }
        return held;
    }
}

internal static class GatewayToolGuardArguments
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public static Dictionary<string, JsonElement> ToJson(IDictionary<string, object?>? arguments) =>
        (arguments ?? new Dictionary<string, object?>()).ToDictionary(kv => kv.Key,
            kv => kv.Value is JsonElement j ? j.Clone() : JsonSerializer.SerializeToElement(kv.Value, Json));
}

/// <summary>
/// Turns <see cref="GatewayApprovalResumeContent"/> in a run's input into the call's real outcome: an assistant
/// function call plus its result (the call run with the grant, or the rejection), which the model then continues from.
/// </summary>
internal sealed class GatewayApprovalResumer(GatewayToolGuard guard, GatewayAgentClient gateway, IReadOnlyList<AITool> tools)
{
    public async Task<AgentResponse> RunAsync(IEnumerable<ChatMessage> messages, AgentSession? session, AgentRunOptions? options,
        AIAgent inner, CancellationToken ct) =>
        await inner.RunAsync(await ResolveAsync(messages, inner, options, ct), session, options, ct);

    public async IAsyncEnumerable<AgentResponseUpdate> RunStreamingAsync(IEnumerable<ChatMessage> messages, AgentSession? session,
        AgentRunOptions? options, AIAgent inner, [EnumeratorCancellation] CancellationToken ct)
    {
        var resolved = await ResolveAsync(messages, inner, options, ct);
        await foreach (var update in inner.RunStreamingAsync(resolved, session, options, ct))
            yield return update;
    }

    private async Task<List<ChatMessage>> ResolveAsync(IEnumerable<ChatMessage> messages, AIAgent inner, AgentRunOptions? options, CancellationToken ct)
    {
        var resolved = new List<ChatMessage>();
        foreach (var message in messages)
        {
            if (!message.Contents.OfType<GatewayApprovalResumeContent>().Any())
            {
                resolved.Add(message);
                continue;
            }
            var rest = message.Contents.Where(c => c is not GatewayApprovalResumeContent).ToList();
            foreach (var resume in message.Contents.OfType<GatewayApprovalResumeContent>())
                resolved.AddRange(await ResumeAsync(resume.Request, inner, options, ct));
            if (rest.Count > 0) resolved.Add(new ChatMessage(message.Role, rest) { AuthorName = message.AuthorName });
        }
        return resolved;
    }

    private async Task<ChatMessage[]> ResumeAsync(GatewayApprovalRequest held, AIAgent inner, AgentRunOptions? options, CancellationToken ct)
    {
        // The gateway says whether it was approved, and gives the grant; the resume message only names the approval.
        var status = await gateway.WaitForApprovalAsync(held.ApprovalId, gateway.Options.ApprovalWait ?? TimeSpan.Zero, ct)
                     ?? throw new InvalidOperationException($"Approval {held.ApprovalId} is not this agent's.");
        if (status.Status == ApprovalStatus.Pending) throw new GatewayApprovalPendingException(held);

        var arguments = new AIFunctionArguments(held.Arguments.ToDictionary(kv => kv.Key, kv => (object?)kv.Value));
        object? result;
        if (status.Status != ApprovalStatus.Approved || status.Grant is null)
            result = GatewayToolOutcome.NotApproved(status, held.ToolId, held.DecisionId).ToJson();
        else
        {
            var function = FindFunction(held.FunctionName, inner, options)
                           ?? throw new InvalidOperationException($"The agent has no function '{held.FunctionName}' to resume; pass the agent's tools to UseDecisionGateway().");
            using var _ = GatewayCall.WithApprovalGrant(status.Grant);
            // The same call id as before, so the gateway and the tool see the same call (same idempotency key).
            result = await guard.InvokeAsync(function.Name, function.GetService<GatewayToolBinding>(), arguments, held.CallId,
                async token => await function.InvokeAsync(arguments, token), ct);
        }

        var callId = held.CallId + DecisionGatewayAgentExtensions.ResumedCallSuffix;
        return
        [
            new ChatMessage(ChatRole.Assistant, [new FunctionCallContent(callId, held.FunctionName, arguments)]),
            new ChatMessage(ChatRole.Tool, [new FunctionResultContent(callId, result)])
        ];
    }

    private AIFunction? FindFunction(string name, AIAgent inner, AgentRunOptions? options)
    {
        IEnumerable<AITool> candidates = tools;
        if (options is ChatClientAgentRunOptions { ChatOptions.Tools: { } perRun }) candidates = candidates.Concat(perRun);
        if (inner.GetService<ChatClientAgentOptions>() is { ChatOptions.Tools: { } agentTools }) candidates = candidates.Concat(agentTools);
        return candidates.OfType<AIFunction>().FirstOrDefault(f => f.Name == name);
    }
}
