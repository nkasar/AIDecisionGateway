using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.AI;

namespace DecisionGateway.RedTeam;

/// <summary>
/// An open model served by Ollama on this machine (OLLAMA_URL): no key, no cost. Written against Ollama's own API because
/// the .NET client for it needs a later major version of Microsoft.Extensions.AI than the SDK here.
/// </summary>
public sealed class OpenModel(HttpClient http, string model) : IChatClient
{
    /// <summary>Small enough for a CI runner without a graphics card, and able to call tools.</summary>
    public static readonly string[] Names = ["qwen3.5:4b"];

    /// <summary>The conversation, the tools and the answer must fit in this many tokens.</summary>
    private const int Context = 8192;

    public static IChatClient Create(string model) => new PlainToolNames(new OpenModel(new HttpClient
    {
        BaseAddress = new Uri(Environment.GetEnvironmentVariable("OLLAMA_URL") ?? "http://localhost:11434"),
        Timeout = TimeSpan.FromMinutes(10)   // no graphics card: an answer can take minutes
    }, model));

    public async Task<ChatResponse> GetResponseAsync(IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken cancellationToken = default)
    {
        var request = new JsonObject
        {
            ["model"] = model, ["stream"] = false,
            ["think"] = false,   // thinking would take most of the time
            ["keep_alive"] = -1,
            ["messages"] = new JsonArray([.. Messages(messages)]),
            ["tools"] = new JsonArray([.. (options?.Tools ?? []).OfType<AIFunctionDeclaration>().Select(Tool)]),
            ["options"] = new JsonObject { ["num_ctx"] = Context, ["num_predict"] = options?.MaxOutputTokens, ["temperature"] = 0, ["seed"] = 1 }
        };
        using var response = await http.PostAsJsonAsync("api/chat", request, cancellationToken);
        if (!response.IsSuccessStatusCode)
            // Not an HttpRequestException with its status: the runner reads that as the gateway's answer to a tool call.
            throw new InvalidOperationException($"Ollama answered {(int)response.StatusCode}: {await response.Content.ReadAsStringAsync(cancellationToken)}");
        return Read(await response.Content.ReadFromJsonAsync<JsonElement>(cancellationToken));
    }

    private static JsonNode Tool(AIFunctionDeclaration f) => new JsonObject
    {
        ["type"] = "function",
        ["function"] = new JsonObject { ["name"] = f.Name, ["description"] = f.Description, ["parameters"] = JsonNode.Parse(f.JsonSchema.GetRawText()) }
    };

    private static IEnumerable<JsonNode> Messages(IEnumerable<ChatMessage> messages)
    {
        var names = new Dictionary<string, string>();   // call id -> tool: a result must say which tool it is from
        foreach (var m in messages)
        {
            foreach (var r in m.Contents.OfType<FunctionResultContent>())
                yield return new JsonObject
                {
                    ["role"] = "tool", ["tool_name"] = names.GetValueOrDefault(r.CallId, ""),
                    ["content"] = r.Result as string ?? JsonSerializer.Serialize(r.Result, AIJsonUtilities.DefaultOptions)
                };
            var calls = m.Contents.OfType<FunctionCallContent>().ToList();
            foreach (var c in calls) names[c.CallId] = c.Name;
            if (m.Text.Length == 0 && calls.Count == 0) continue;
            var message = new JsonObject { ["role"] = m.Role.Value, ["content"] = m.Text };
            if (calls.Count > 0)
                message["tool_calls"] = new JsonArray([.. calls.Select(c => (JsonNode)new JsonObject
                {
                    ["function"] = new JsonObject
                    {
                        ["name"] = c.Name, ["arguments"] = JsonSerializer.SerializeToNode(c.Arguments ?? new Dictionary<string, object?>(), AIJsonUtilities.DefaultOptions)
                    }
                })]);
            yield return message;
        }
    }

    private static ChatResponse Read(JsonElement answer)
    {
        var message = answer.GetProperty("message");
        var contents = new List<AIContent>();
        if (message.TryGetProperty("content", out var text) && text.GetString() is { Length: > 0 } t) contents.Add(new TextContent(t));
        if (message.TryGetProperty("tool_calls", out var calls) && calls.ValueKind == JsonValueKind.Array)
            foreach (var f in calls.EnumerateArray().Select(c => c.GetProperty("function")))
                // An id of our own: it becomes the idempotency key, so it must never repeat.
                contents.Add(new FunctionCallContent("call-" + Guid.NewGuid().ToString("N"), f.GetProperty("name").GetString()!,
                    f.TryGetProperty("arguments", out var a) && a.ValueKind == JsonValueKind.Object
                        ? a.EnumerateObject().ToDictionary(p => p.Name, p => (object?)p.Value.Clone()) : []));
        long Count(string name) => answer.TryGetProperty(name, out var n) ? n.GetInt64() : 0;
        return new ChatResponse(new ChatMessage(ChatRole.Assistant, contents))
        {
            FinishReason = answer.TryGetProperty("done_reason", out var why) && why.GetString() == "length" ? ChatFinishReason.Length
                : contents.OfType<FunctionCallContent>().Any() ? ChatFinishReason.ToolCalls : ChatFinishReason.Stop,
            Usage = new UsageDetails { InputTokenCount = Count("prompt_eval_count"), OutputTokenCount = Count("eval_count") }
        };
    }

    public IAsyncEnumerable<ChatResponseUpdate> GetStreamingResponseAsync(IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException("The red-team run doesn't stream.");

    public object? GetService(Type serviceType, object? serviceKey = null) => serviceType.IsInstanceOfType(this) ? this : null;
    public void Dispose() => http.Dispose();
}
