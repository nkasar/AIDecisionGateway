using DecisionGateway.AuditBot;

static void Log(string line) => Console.WriteLine($"{DateTimeOffset.UtcNow:yyyy-MM-ddTHH:mm:ssZ} {line}");

Settings settings;
try
{
    settings = Settings.Load(Environment.GetEnvironmentVariable, File.ReadAllText);
}
catch (InvalidOperationException error)
{
    Log($"Can't start: {error.Message}. See README, \"Promotion from Slack\".");
    return 1;
}

using var stop = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Cancel(); };
using var terminated = System.Runtime.InteropServices.PosixSignalRegistration.Create(
    System.Runtime.InteropServices.PosixSignal.SIGTERM, signal => { signal.Cancel = true; stop.Cancel(); });

using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
var slack = new Slack(http, settings, Log);
var bot = new Bot(settings, new GitHub(http, settings, TimeProvider.System), slack.ReplyAsync, TimeProvider.System, Log);
Log($"Listening for {settings.Promoters.Count} promoters of {settings.Repository}.");
await slack.ListenAsync(mention => bot.HandleAsync(mention, stop.Token), stop.Token);
return 0;
