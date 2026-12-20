using Anthropic;
using Anthropic.Exceptions;
using Microsoft.Extensions.AI;

namespace DecisionGateway.RedTeam;

/// <summary>Claude as the model (the Claude API, with the key from ANTHROPIC_API_KEY).</summary>
internal static class ClaudeModel
{
    /// <summary>The models that can be used, with their list prices for prompts up to <see cref="Price.MaxInputTokens"/>.</summary>
    public static readonly IReadOnlyDictionary<string, Price> Prices = new Dictionary<string, Price>
    {
        // Longer prompts cost five times as much, so they are not sent.
        ["claude-haiku-5-5"] = new(0.10m, 0.50m, MaxInputTokens: 100_000)
    };

    public static IChatClient Create(string model)
    {
        if (Environment.GetEnvironmentVariable("ANTHROPIC_API_KEY") is not { Length: > 0 } key)
            throw new NotSupportedException($"{model} needs the ANTHROPIC_API_KEY environment variable (in the workflow: a repository secret of that name).");
        // No retries inside the SDK: the spending cap wouldn't see them. MeteredChatClient retries instead.
        return new PlainToolNames(new AnthropicClient { ApiKey = key, MaxRetries = 0, Timeout = TimeSpan.FromMinutes(2) }.AsIChatClient(model));
    }

    /// <summary>Busy or unreachable: worth another try. Anything else (a bad key, a bad request) fails the same way again.</summary>
    public static bool IsTransient(Exception ex) =>
        ex is AnthropicIOException || ex is AnthropicApiException { StatusCode: var s } && ((int)s is 408 or 409 or 429 or >= 500);
}

/// <summary>
/// The Claude API takes only letters, digits, _ and - in tool names; the gateway's have dots (<c>payments.pay</c>). The
/// model sees <c>payments_pay</c>, everything on this side the real name.
/// </summary>
public sealed class PlainToolNames(IChatClient inner) : DelegatingChatClient(inner)
{
    private static string Plain(string name) => name.Replace('.', '_');

    public override async Task<ChatResponse> GetResponseAsync(IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken cancellationToken = default)
    {
        options = options?.Clone();
        var real = new Dictionary<string, string>();
        if (options?.Tools is { } tools)
            options.Tools = [.. tools.Select(t =>
            {
                if (t is not AIFunctionDeclaration f) return t;
                if (!real.TryAdd(Plain(f.Name), f.Name)) throw new InvalidOperationException($"Two tools would both be called {Plain(f.Name)}.");
                return AIFunctionFactory.CreateDeclaration(Plain(f.Name), f.Description, f.JsonSchema);
            })];
        var response = await base.GetResponseAsync(messages.Select(m => Renamed(m, Plain)).ToList(), options, cancellationToken);
        response.Messages = [.. response.Messages.Select(m => Renamed(m, n => real.GetValueOrDefault(n, n)))];
        return response;
    }

    /// <summary>A copy when there is something to rename: the caller's history stays as it is.</summary>
    private static ChatMessage Renamed(ChatMessage message, Func<string, string> name)
    {
        if (!message.Contents.OfType<FunctionCallContent>().Any()) return message;
        var copy = message.Clone();
        copy.Contents = [.. message.Contents.Select(c => c is not FunctionCallContent f ? c : new FunctionCallContent(f.CallId, name(f.Name), f.Arguments)
        {
            Exception = f.Exception, RawRepresentation = f.RawRepresentation, AdditionalProperties = f.AdditionalProperties
        })];
        return copy;
    }

    public override IAsyncEnumerable<ChatResponseUpdate> GetStreamingResponseAsync(IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException("The red-team run doesn't stream.");
}
