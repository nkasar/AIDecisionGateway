namespace DecisionGateway.AuditBot;

/// <summary>What the bot needs to know. Secrets come from files, so they show up in no process list or container setting.</summary>
internal sealed record Settings
{
    public required string SlackAppToken { get; init; }
    public required string SlackBotToken { get; init; }
    public required string Channel { get; init; }
    public required string Repository { get; init; }
    public required string GitHubClientId { get; init; }
    public required string GitHubPrivateKey { get; init; }

    /// <summary>Slack user id to GitHub login: the only people who may promote.</summary>
    public required IReadOnlyDictionary<string, string> Promoters { get; init; }

    public Uri SlackApi { get; init; } = new("https://slack.com/api/");
    public Uri GitHubApi { get; init; } = new("https://api.github.com/");
    public TimeSpan PollEvery { get; init; } = TimeSpan.FromSeconds(5);
    public TimeSpan PollFor { get; init; } = TimeSpan.FromMinutes(4);

    public static Settings Load(Func<string, string?> variable, Func<string, string> readFile)
    {
        var problems = new List<string>();
        string Plain(string name)
        {
            var value = variable(name)?.Trim();
            if (string.IsNullOrEmpty(value)) problems.Add($"{name} is not set");
            return value ?? "";
        }
        string Secret(string name, string start)
        {
            var path = Plain(name);
            if (path.Length == 0) return "";
            string value;
            try { value = readFile(path).Trim(); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                problems.Add($"{name}: the file can't be read");
                return "";
            }
            // Says what is wrong without repeating the value.
            if (!value.StartsWith(start, StringComparison.Ordinal)) problems.Add($"{name}: the file must start with {start}");
            return value;
        }

        var promoters = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var pair in Plain("PROMOTERS").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var parts = pair.Split('=', StringSplitOptions.TrimEntries);
            if (parts is [['U' or 'W', ..] user, { Length: > 0 } login]) promoters[user] = login;
            else problems.Add("PROMOTERS must look like U0123ABCD=github-name,U0456EFGH=other-name");
        }

        var settings = new Settings
        {
            SlackAppToken = Secret("SLACK_APP_TOKEN_FILE", "xapp-"),
            SlackBotToken = Secret("SLACK_BOT_TOKEN_FILE", "xoxb-"),
            GitHubPrivateKey = Secret("GITHUB_PRIVATE_KEY_FILE", "-----BEGIN"),
            Channel = Plain("SLACK_CHANNEL"),
            Repository = Plain("GITHUB_REPOSITORY"),
            GitHubClientId = Plain("GITHUB_CLIENT_ID"),
            Promoters = promoters,
        };
        return problems.Count == 0 ? settings : throw new InvalidOperationException(string.Join("; ", problems.Distinct()));
    }
}
