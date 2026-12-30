using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json.Nodes;

namespace DecisionGateway.AuditBot;

/// <summary>A message that mentions the bot.</summary>
internal sealed record Mention(string Channel, string User, string Text, string Time, string Thread);

/// <summary>
/// Slack's Socket Mode: the bot connects out and Slack sends events down that connection, so nothing listens for
/// connections from outside.
/// </summary>
internal sealed class Slack(HttpClient http, Settings settings, Action<string> log)
{
    private const int LargestMessage = 1024 * 1024;

    public async Task ListenAsync(Func<Mention, Task> onMention, CancellationToken stop)
    {
        var wait = TimeSpan.FromSeconds(1);
        while (!stop.IsCancellationRequested)
        {
            try
            {
                await ConnectOnceAsync(onMention, () => wait = TimeSpan.FromSeconds(1), stop);
                log("Slack closed the connection; connecting again.");   // normal: Slack renews it every few hours
            }
            catch (Exception error) when (!stop.IsCancellationRequested &&
                error is HttpRequestException or WebSocketException or IOException or InvalidOperationException or OperationCanceledException or System.Text.Json.JsonException)
            {
                log($"No connection to Slack ({error.Message}); trying again in {wait.TotalSeconds:0} s.");
            }
            await Task.Delay(wait, stop).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            wait = TimeSpan.FromSeconds(Math.Min(wait.TotalSeconds * 2, 60));
        }
    }

    public async Task ReplyAsync(Mention to, string text, CancellationToken stop) =>
        await CallAsync("chat.postMessage", settings.SlackBotToken, new JsonObject
        {
            ["channel"] = to.Channel, ["thread_ts"] = to.Thread, ["text"] = text, ["unfurl_links"] = false,
        }, stop);

    /// <summary>Slack gives &amp;, &lt; and &gt; a meaning, such as notifying a whole channel.</summary>
    public static string Escape(string text) => text.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;");

    private async Task ConnectOnceAsync(Func<Mention, Task> onMention, Action connected, CancellationToken stop)
    {
        var opened = await CallAsync("apps.connections.open", settings.SlackAppToken, null, stop);
        using var socket = new ClientWebSocket();
        socket.Options.KeepAliveInterval = TimeSpan.FromSeconds(15);
        socket.Options.KeepAliveTimeout = TimeSpan.FromSeconds(30);   // notices a connection that died silently
        await socket.ConnectAsync(new Uri((string)opened["url"]!), stop);

        while (await ReceiveAsync(socket, stop) is { } text)
        {
            var message = JsonNode.Parse(text)!;
            // Answer first: Slack sends an event again when it hears nothing within three seconds.
            if ((string?)message["envelope_id"] is { } envelope)
                await socket.SendAsync(Encoding.UTF8.GetBytes(new JsonObject { ["envelope_id"] = envelope }.ToJsonString()),
                    WebSocketMessageType.Text, true, stop);
            switch ((string?)message["type"])
            {
                case "hello":
                    connected();
                    log("Connected to Slack.");
                    break;
                case "disconnect":
                    return;
                case "events_api" when ReadMention(message["payload"]?["event"]) is { } mention:
                    _ = onMention(mention);   // not awaited: the connection has to keep being read
                    break;
            }
        }
    }

    private static Mention? ReadMention(JsonNode? e)
    {
        // Messages from bots, this one included, are never commands. Nor are edits, which come with a subtype.
        if ((string?)e?["type"] != "app_mention" || e["bot_id"] is not null || e["subtype"] is not null || e["edited"] is not null) return null;
        return (string?)e["channel"] is { } channel && (string?)e["user"] is { } user && (string?)e["ts"] is { } time
            ? new(channel, user, (string?)e["text"] ?? "", time, (string?)e["thread_ts"] ?? time) : null;
    }

    private static async Task<string?> ReceiveAsync(ClientWebSocket socket, CancellationToken stop)
    {
        var buffer = new byte[16 * 1024];
        using var whole = new MemoryStream();
        while (true)
        {
            var part = await socket.ReceiveAsync(buffer.AsMemory(), stop);
            if (part.MessageType == WebSocketMessageType.Close) return null;
            whole.Write(buffer, 0, part.Count);
            if (whole.Length > LargestMessage) throw new InvalidOperationException("Slack sent a message that is too long");
            if (part.EndOfMessage) return Encoding.UTF8.GetString(whole.GetBuffer(), 0, (int)whole.Length);
        }
    }

    private async Task<JsonNode> CallAsync(string method, string token, JsonObject? body, CancellationToken stop)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(settings.SlackApi, method));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (body is not null) request.Content = JsonContent.Create(body);
        using var response = await http.SendAsync(request, stop);
        response.EnsureSuccessStatusCode();
        var answer = JsonNode.Parse(await response.Content.ReadAsStringAsync(stop))!;
        // Slack answers 200 even when it refuses.
        return (bool?)answer["ok"] == true ? answer : throw new HttpRequestException($"Slack refused {method}: {(string?)answer["error"]}");
    }
}
