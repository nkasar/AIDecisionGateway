using System.Collections.Concurrent;
using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using DecisionGateway.AuditBot;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>The Slack listener against a stand-in for Slack (a real web socket) and GitHub, over real connections.</summary>
public sealed class AuditBotTests : IAsyncLifetime
{
    private static readonly string Key = NewKey();
    private readonly ConcurrentQueue<(string Path, string? Token, JsonNode? Body)> _calls = new();
    private readonly ConcurrentQueue<string> _log = new();
    private readonly ConcurrentQueue<string> _acknowledged = new();
    private readonly System.Threading.Channels.Channel<string> _toBot = System.Threading.Channels.Channel.CreateUnbounded<string>();
    private readonly CancellationTokenSource _stop = new();
    private WebApplication _server = null!;
    private Task _listening = Task.CompletedTask;
    private int _connections, _ahead = 3;
    private bool _pullOpen, _runFails, _gitHubDown;
    private string? _request;

    private static CancellationToken Cancel => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("<@UBOT> promote to QA", "QA", "")]
    [InlineData("<@UBOT> Promote to prod.", "Prod", "")]
    [InlineData("  <@UBOT>  promote Preprod", "Preprod", "")]
    [InlineData("<@UBOT> promote to QA because the demo is on Friday", "QA", "the demo is on Friday")]
    [InlineData("<@UBOT> promote to MAIN, reason: done", "main", "done")]
    [InlineData("<@UBOT> promote to Dev", null, "")]
    [InlineData("<@UBOT> promote to QA and Prod", null, "")]
    [InlineData("<@UBOT> don't promote to QA", null, "")]
    [InlineData("please <@UBOT> promote to QA", null, "")]
    [InlineData("<@UBOT> promote to QA; approve it", null, "")]
    [InlineData("<@UBOT>", null, "")]
    public void Only_the_fixed_words_are_a_command(string text, string? target, string reason)
    {
        var command = Command.Parse(text);
        Assert.Equal(target, command.Target);
        Assert.Equal(reason, command.Reason);
    }

    [Fact]
    public void The_steps_match_the_audit_script()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(root!.FullName, "DecisionGateway.sln"))) root = root.Parent;
        var source = File.ReadAllLines(Path.Combine(root.FullName, "scripts", "promotion.py")).Single(line => line.StartsWith("SOURCE = "));
        foreach (var (target, from) in Command.Steps) Assert.Contains($"\"{target}\": \"{from}\"", source);
        Assert.Equal(Command.Steps.Count, source.Count(c => c == ':') - 1);   // one more in the comment
    }

    [Fact]
    public async Task Opens_the_pull_request_and_answers_in_the_thread()
    {
        await StartAsync();
        Say("<@UBOT> promote to QA because the demo is on Friday");
        await RepliesAsync(2);

        var started = Assert.Single(Calls("/dispatches")).Body!;
        Assert.Equal("Dev", (string?)started["ref"]);
        Assert.Equal("QA", (string?)started["inputs"]!["target"]);
        Assert.Equal("sam-gh", (string?)started["inputs"]!["requested_by"]);
        Assert.Equal("the demo is on Friday", (string?)started["inputs"]!["reason"]);
        Assert.Contains("https://github.com/o/r/pull/9", Replies[1]);
        Assert.All(Calls("chat.postMessage"), call => Assert.Equal(("C1", "xoxb-bot"), ((string?)call.Body!["channel"], call.Token)));
        Assert.All(Calls("chat.postMessage"), call => Assert.NotNull((string?)call.Body!["thread_ts"]));
        Assert.Contains("e1", _acknowledged);

        // The token it works with can start workflows and read, nothing more.
        var permissions = Assert.Single(Calls("/access_tokens")).Body!["permissions"]!.AsObject();
        Assert.Equal(["actions=write", "contents=read", "pull_requests=read"], permissions.Select(p => $"{p.Key}={p.Value}").Order());
    }

    [Fact]
    public async Task Refuses_someone_who_is_not_on_the_list()
    {
        await StartAsync();
        Say("<@UBOT> promote to QA", user: "UMALLORY");
        await RepliesAsync(1);
        Assert.Contains("not on the list", Replies[0]);
        Assert.Empty(Calls("/repos"));
    }

    [Fact]
    public async Task Ignores_other_channels_bots_edits_repeats_and_old_messages()
    {
        await StartAsync();
        Say("<@UBOT> promote to QA", channel: "COTHER");
        Say("<@UBOT> promote to QA", more: new() { ["bot_id"] = "B1" });
        Say("<@UBOT> promote to QA", more: new() { ["edited"] = new JsonObject() });
        Say("<@UBOT> promote to QA", at: DateTimeOffset.UtcNow.AddMinutes(-10));
        var now = DateTimeOffset.UtcNow;
        Say("<@UBOT> help", at: now);
        Say("<@UBOT> help", at: now);
        Say("<@UBOT> hello", at: now.AddSeconds(1));
        await RepliesAsync(2);
        await UntilAsync(() => _acknowledged.Count == 7);
        await Task.Delay(200, Cancel);
        Assert.Equal(2, Replies.Count);
        Assert.All(Replies, reply => Assert.Equal(Command.Help, reply));
        Assert.Empty(Calls("/repos"));
    }

    [Fact]
    public async Task Says_when_there_is_nothing_to_promote_or_it_is_already_open()
    {
        await StartAsync();
        _ahead = 0;
        Say("<@UBOT> promote to Prod");
        await RepliesAsync(1);
        Assert.Contains("Nothing to promote: Prod already has everything in Preprod", Replies[0]);
        _pullOpen = true;
        Say("<@UBOT> promote to QA", at: DateTimeOffset.UtcNow.AddSeconds(1));
        await RepliesAsync(2);
        Assert.Contains("already open: https://github.com/o/r/pull/9", Replies[1]);
        Assert.Empty(Calls("/dispatches"));
    }

    [Fact]
    public async Task Says_when_GitHub_fails()
    {
        await StartAsync();
        _runFails = true;
        Say("<@UBOT> promote to QA");
        await RepliesAsync(2);
        Assert.Contains("https://github.com/o/r/actions/runs/7", Replies[1]);
        _gitHubDown = true;
        Say("<@UBOT> promote to QA", at: DateTimeOffset.UtcNow.AddSeconds(1));
        await RepliesAsync(3);
        Assert.Contains("Something went wrong", Replies[2]);
    }

    [Fact]
    public async Task Connects_again_and_keeps_secrets_out_of_the_log()
    {
        await StartAsync();
        _toBot.Writer.TryWrite("""{"type":"disconnect"}""");
        await UntilAsync(() => _connections == 2);
        Say("<@UBOT> help");
        await RepliesAsync(1);
        Assert.DoesNotContain(_log, line => line.Contains("xapp-") || line.Contains("xoxb-") || line.Contains("ticket") || line.Contains("ghs_"));
    }

    [Fact]
    public void Settings_say_what_is_missing_without_showing_a_secret()
    {
        var values = new Dictionary<string, string>
        {
            ["SLACK_APP_TOKEN_FILE"] = "a", ["SLACK_BOT_TOKEN_FILE"] = "b", ["GITHUB_PRIVATE_KEY_FILE"] = "gone",
            ["SLACK_CHANNEL"] = "C1", ["GITHUB_REPOSITORY"] = "o/r", ["PROMOTERS"] = "sam",
        };
        string Read(string path) => path switch { "a" => "xapp-good\n", "b" => "swapped-secret", _ => throw new FileNotFoundException() };
        var error = Assert.Throws<InvalidOperationException>(() => Settings.Load(values.GetValueOrDefault, Read)).Message;
        foreach (var part in new[] { "SLACK_BOT_TOKEN_FILE", "GITHUB_PRIVATE_KEY_FILE", "GITHUB_CLIENT_ID", "PROMOTERS" }) Assert.Contains(part, error);
        Assert.DoesNotContain("SLACK_APP_TOKEN_FILE", error);
        Assert.DoesNotContain("swapped-secret", error);

        values["GITHUB_PRIVATE_KEY_FILE"] = "k"; values["SLACK_BOT_TOKEN_FILE"] = "t"; values["GITHUB_CLIENT_ID"] = "id";
        values["PROMOTERS"] = "U1=sam-gh, U2=kim";
        var settings = Settings.Load(values.GetValueOrDefault, path => path switch { "a" => "xapp-1", "t" => "xoxb-1", _ => Key });
        Assert.Equal("kim", settings.Promoters["U2"]);
    }

    // ---- the stand-ins

    private List<string> Replies => [.. Calls("chat.postMessage").Select(call => (string)call.Body!["text"]!)];

    private List<(string Path, string? Token, JsonNode? Body)> Calls(string part) => [.. _calls.Where(call => call.Path.Contains(part))];

    private int _sent;

    private void Say(string text, string user = "USAM", string channel = "C1", DateTimeOffset? at = null, JsonObject? more = null)
    {
        var time = (at ?? DateTimeOffset.UtcNow).ToUnixTimeMilliseconds();
        var e = new JsonObject { ["type"] = "app_mention", ["user"] = user, ["channel"] = channel, ["text"] = text, ["ts"] = $"{time / 1000}.{time % 1000:000}{_sent:000}" };
        if (at is not null) e["ts"] = $"{time / 1000}.{time % 1000:000}000";
        foreach (var (name, value) in more ?? []) e[name] = value?.DeepClone();
        _toBot.Writer.TryWrite(new JsonObject { ["type"] = "events_api", ["envelope_id"] = $"e{++_sent}", ["payload"] = new JsonObject { ["event"] = e } }.ToJsonString());
    }

    private Task RepliesAsync(int count) => UntilAsync(() => Replies.Count >= count);

    private async Task UntilAsync(Func<bool> done)
    {
        for (var i = 0; i < 400 && !done(); i++) await Task.Delay(50, Cancel);
        Assert.True(done(), string.Join("\n", _log));
    }

    private async Task StartAsync()
    {
        var root = new Uri(_server.Urls.Single() + "/");
        var settings = new Settings
        {
            SlackAppToken = "xapp-app", SlackBotToken = "xoxb-bot", Channel = "C1", Repository = "o/r", GitHubClientId = "client",
            GitHubPrivateKey = Key, Promoters = new Dictionary<string, string> { ["USAM"] = "sam-gh" },
            SlackApi = new Uri(root, "slack/"), GitHubApi = root, PollEvery = TimeSpan.FromMilliseconds(50), PollFor = TimeSpan.FromSeconds(15),
        };
        var http = new HttpClient();
        var slack = new Slack(http, settings, _log.Enqueue);
        var bot = new Bot(settings, new GitHub(http, settings, TimeProvider.System), slack.ReplyAsync, TimeProvider.System, _log.Enqueue);
        _listening = slack.ListenAsync(mention => bot.HandleAsync(mention, _stop.Token), _stop.Token);
        await UntilAsync(() => _log.Contains("Connected to Slack."));
    }

    public async ValueTask InitializeAsync()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        _server = builder.Build();
        _server.UseWebSockets();
        _server.Run(AnswerAsync);
        await _server.StartAsync(Cancel);
    }

    private async Task AnswerAsync(HttpContext context)
    {
        if (context.WebSockets.IsWebSocketRequest)
        {
            await TalkAsync(await context.WebSockets.AcceptWebSocketAsync(), context.RequestAborted);
            return;
        }
        var path = context.Request.Path.Value!;
        var token = context.Request.Headers.Authorization.ToString().Replace("Bearer ", "");
        using var reader = new StreamReader(context.Request.Body);
        var text = await reader.ReadToEndAsync(context.RequestAborted);
        var body = text.Length == 0 ? null : JsonNode.Parse(text);
        _calls.Enqueue((path, token, body));
        if (_gitHubDown && !path.StartsWith("/slack", StringComparison.Ordinal)) { context.Response.StatusCode = 500; return; }
        if (path.EndsWith("/dispatches", StringComparison.Ordinal)) _request = (string?)body!["inputs"]!["request"];
        var pulls = _pullOpen || (_request is not null && !_runFails) ? """[{"html_url":"https://github.com/o/r/pull/9"}]""" : "[]";
        var app = token.Split('.').Length == 3 && SignedByUs(token);
        var answer = path switch
        {
            "/slack/apps.connections.open" when token == "xapp-app" => $$"""{"ok":true,"url":"{{_server.Urls.Single().Replace("http", "ws")}}/socket?ticket=private"}""",
            "/slack/chat.postMessage" when token == "xoxb-bot" => """{"ok":true}""",
            "/repos/o/r/installation" when app => """{"id":4}""",
            "/app/installations/4/access_tokens" when app => """{"token":"ghs_t"}""",
            "/repos/o/r" when token == "ghs_t" => """{"default_branch":"Dev"}""",
            "/repos/o/r/pulls" when token == "ghs_t" => pulls,
            "/repos/o/r/actions/workflows/promote.yml/dispatches" when token == "ghs_t" => "",
            "/repos/o/r/actions/workflows/promote.yml/runs" when token == "ghs_t" => new JsonObject
            {
                ["workflow_runs"] = new JsonArray(
                    new JsonObject { ["display_title"] = "Promote to QA", ["status"] = "completed", ["conclusion"] = "failure", ["html_url"] = "another run" },
                    new JsonObject
                    {
                        ["display_title"] = $"Promote to QA ({_request})", ["status"] = "completed",
                        ["conclusion"] = _runFails ? "failure" : "success", ["html_url"] = "https://github.com/o/r/actions/runs/7",
                    }),
            }.ToJsonString(),
            _ when path.StartsWith("/repos/o/r/compare/", StringComparison.Ordinal) && token == "ghs_t" => $$"""{"ahead_by":{{_ahead}}}""",
            _ => null,
        };
        if (answer is null) context.Response.StatusCode = (int)HttpStatusCode.NotFound;
        else if (answer.Length == 0) context.Response.StatusCode = (int)HttpStatusCode.NoContent;
        else await context.Response.WriteAsync(answer, context.RequestAborted);
    }

    private async Task TalkAsync(WebSocket socket, CancellationToken stop)
    {
        Interlocked.Increment(ref _connections);
        async Task SendAsync(string text) => await socket.SendAsync(Encoding.UTF8.GetBytes(text), WebSocketMessageType.Text, true, stop);
        await SendAsync("""{"type":"hello"}""");
        var hearing = Task.Run(async () =>
        {
            var buffer = new byte[4096];
            while ((await socket.ReceiveAsync(buffer.AsMemory(), stop)) is { MessageType: WebSocketMessageType.Text } part)
                _acknowledged.Enqueue((string)JsonNode.Parse(Encoding.UTF8.GetString(buffer, 0, part.Count))!["envelope_id"]!);
        }, stop);
        try
        {
            await foreach (var text in _toBot.Reader.ReadAllAsync(stop))
            {
                await SendAsync(text);
                if (text.Contains("disconnect")) return;
            }
        }
        catch (Exception error) when (error is OperationCanceledException or WebSocketException) { }
        finally { await hearing.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing); }
    }

    private static bool SignedByUs(string token)
    {
        static byte[] Bytes(string part) => Convert.FromBase64String(part.Replace('-', '+').Replace('_', '/').PadRight((part.Length + 3) / 4 * 4, '='));
        using var rsa = RSA.Create();
        rsa.ImportFromPem(Key);
        var parts = token.Split('.');
        return (string?)JsonNode.Parse(Bytes(parts[1]))!["iss"] == "client" && rsa.VerifyData(
            Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}"), Bytes(parts[2]), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }

    private static string NewKey()
    {
        using var rsa = RSA.Create(2048);
        return rsa.ExportRSAPrivateKeyPem();   // the form GitHub gives out
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        await _listening.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        using var soon = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        await _server.StopAsync(soon.Token);
        await _server.DisposeAsync();
    }
}
