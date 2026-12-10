using System.Runtime.CompilerServices;
using System.Text.Json;
using DecisionGateway.Sdk;
using Microsoft.Extensions.AI;

namespace DecisionGateway.Samples.Agent;

/// <summary>One scripted turn: the tool call the "model" makes for a user request.</summary>
public sealed record ScriptedCall(string Tool, Dictionary<string, object?> Arguments, string CallId);

/// <summary>
/// A stand-in chat model so the sample runs offline and in CI. It behaves like a model with tool calling:
/// it may only call tools it was offered, it calls one, then explains the result in its answer. Replace it
/// with any real <see cref="IChatClient"/>; the gateway part of the pipeline stays the same.
/// </summary>
public sealed class ScriptedChatClient(ScriptedCall call) : IChatClient
{
    public Task<ChatResponse> GetResponseAsync(IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken ct = default)
    {
        var history = messages.ToList();
        var result = history.SelectMany(m => m.Contents).OfType<FunctionResultContent>().LastOrDefault(r => r.CallId == call.CallId);
        if (result is not null) return Task.FromResult(Say(Explain(result.Result)));

        var offered = options?.Tools?.OfType<AIFunctionDeclaration>().Any(t => t.Name == call.Tool) == true;
        if (!offered) return Task.FromResult(Say($"I can't do that: I have no tool named '{call.Tool}'."));

        return Task.FromResult(new ChatResponse(new ChatMessage(ChatRole.Assistant,
            [new FunctionCallContent(call.CallId, call.Tool, call.Arguments)])));
    }

    private static string Explain(object? result)
    {
        if (GatewayToolOutcome.TryRead(result, out var o))
            return o.Status switch
            {
                GatewayToolOutcome.PendingApproval => $"That needs approval before it can happen, so I have not done it yet (approval {o.ApprovalId}).",
                GatewayToolOutcome.ApprovalRejected => $"That was not approved, so I did not do it: {o.Message}",
                GatewayToolOutcome.Denied => $"I'm not allowed to do that: {o.Message}",
                GatewayToolOutcome.StepUpRequired => "Please sign in again first; then I can try once more.",
                _ => $"That did not run: {o.Message}"
            };
        var text = ToolResults.Json(result) is { ValueKind: not JsonValueKind.Undefined } j ? JsonSerializer.Serialize(j) : $"{result}";
        return "Done: " + (text.Length > 120 ? text[..120] + "..." : text);
    }

    private static ChatResponse Say(string text) => new(new ChatMessage(ChatRole.Assistant, text));

    public async IAsyncEnumerable<ChatResponseUpdate> GetStreamingResponseAsync(IEnumerable<ChatMessage> messages,
        ChatOptions? options = null, [EnumeratorCancellation] CancellationToken ct = default)
    {
        foreach (var update in (await GetResponseAsync(messages, options, ct)).ToChatResponseUpdates())
            yield return update;
    }

    public object? GetService(Type serviceType, object? serviceKey = null) => serviceType.IsInstanceOfType(this) ? this : null;
    public void Dispose() { }
}

public static class ToolResults
{
    /// <summary>The JSON a tool returned: an HTTP tool's body, or the text of an MCP tool result.</summary>
    public static JsonElement Json(object? result)
    {
        if (result is not JsonElement e) return default;
        if (e.ValueKind == JsonValueKind.Object && e.TryGetProperty("content", out var content) && content.ValueKind == JsonValueKind.Array)
        {
            foreach (var block in content.EnumerateArray())
                if (block.TryGetProperty("text", out var text) && text.GetString() is { } s)
                {
                    try { using var doc = JsonDocument.Parse(s); return doc.RootElement.Clone(); }
                    catch (JsonException) { return JsonSerializer.SerializeToElement(s); }
                }
        }
        return e;
    }
}
