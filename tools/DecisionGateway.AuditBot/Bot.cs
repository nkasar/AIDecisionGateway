using System.Collections.Concurrent;
using System.Globalization;

namespace DecisionGateway.AuditBot;

/// <summary>
/// Answers one mention: checks the channel, the person and the command, then asks GitHub to open the pull request. It
/// holds no right to approve or merge, and GitHub's own rules still apply to what it opens.
/// </summary>
internal sealed class Bot(Settings settings, GitHub github, Func<Mention, string, CancellationToken, Task> reply, TimeProvider time, Action<string> log)
{
    private static readonly TimeSpan Oldest = TimeSpan.FromMinutes(5);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _seen = new();

    public async Task HandleAsync(Mention mention, CancellationToken stop)
    {
        try
        {
            if (mention.Channel != settings.Channel || !IsNew(mention)) return;
            var command = Command.Parse(mention.Text);
            if (command.Target is null)
            {
                await reply(mention, Command.Help, stop);
                return;
            }
            if (!settings.Promoters.TryGetValue(mention.User, out var login))
            {
                log($"Refused {mention.User}: not on the list of promoters.");
                await reply(mention, "Sorry, you're not on the list of people who can promote. Ask whoever runs this bot to add you.", stop);
                return;
            }
            await PromoteAsync(mention, command, login, stop);
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        catch (Exception error)
        {
            log($"Failed: {error.GetType().Name}: {error.Message}");
            try { await reply(mention, "Something went wrong, and I can't tell whether the pull request was opened. Check GitHub before you ask again.", stop); }
            catch (Exception second) { log($"Couldn't tell Slack either: {second.Message}"); }
        }
    }

    private async Task PromoteAsync(Mention mention, Command command, string login, CancellationToken stop)
    {
        var step = $"{command.Source} \u2192 {command.Target}";
        var token = await github.SignInAsync(stop);
        if (await github.PullRequestAsync(token, command, stop) is { } open)
        {
            await reply(mention, $"{step} is already open: {open}", stop);
            return;
        }
        var commits = await github.CommitsWaitingAsync(token, command.Source, command.Target!, stop);
        if (commits == 0)
        {
            await reply(mention, $"Nothing to promote: {command.Target} already has everything in {command.Source}. " +
                "Changes move up one step at a time, so they have to reach " + command.Source + " first.", stop);
            return;
        }

        var request = Guid.NewGuid().ToString("N")[..12];
        await github.StartPromotionAsync(token, command, login, request, stop);
        log($"{mention.User} ({login}) asked for {step}, request {request}.");
        await reply(mention, $"Asking GitHub to open {step} ({commits} commits), requested by {Slack.Escape(login)}.", stop);

        var until = time.GetUtcNow() + settings.PollFor;
        while (time.GetUtcNow() < until)
        {
            await Task.Delay(settings.PollEvery, time, stop);
            if (await github.ResultAsync(token, request, stop) is not { } result) continue;
            var pull = result.Succeeded ? await github.PullRequestAsync(token, command, stop) : null;
            await reply(mention, pull is null
                ? $"GitHub didn't open the pull request. This says why: {result.Url}"
                : $"Opened: {pull}\nThe audit and the checks are running. A person has to approve and merge it.", stop);
            return;
        }
        await reply(mention, "GitHub is taking longer than usual. Look for the pull request there before you ask again.", stop);
    }

    /// <summary>Slack may send an event twice, or late after a lost connection. Neither may start a promotion.</summary>
    private bool IsNew(Mention mention)
    {
        var now = time.GetUtcNow();
        foreach (var (key, at) in _seen)
            if (now - at > Oldest * 2) _seen.TryRemove(key, out _);
        return double.TryParse(mention.Time, NumberStyles.Float, CultureInfo.InvariantCulture, out var seconds)
            && now - DateTimeOffset.UnixEpoch.AddSeconds(seconds) < Oldest
            && _seen.TryAdd($"{mention.Channel}/{mention.Time}", now);
    }
}
