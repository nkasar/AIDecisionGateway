using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace DecisionGateway.AuditBot;

/// <summary>Starts the promote workflow as the GitHub App, with a token for this repository that lasts an hour at most.</summary>
internal sealed class GitHub(HttpClient http, Settings settings, TimeProvider time)
{
    private const string Workflow = "actions/workflows/promote.yml";

    public async Task<string> SignInAsync(CancellationToken stop)
    {
        var installation = await SendAsync(HttpMethod.Get, $"repos/{settings.Repository}/installation", AppToken(), null, stop);
        var answer = await SendAsync(HttpMethod.Post, $"app/installations/{(long)installation!["id"]!}/access_tokens", AppToken(), new JsonObject
        {
            ["repositories"] = new JsonArray(settings.Repository.Split('/')[1]),
            ["permissions"] = new JsonObject { ["actions"] = "write", ["contents"] = "read", ["pull_requests"] = "read" },
        }, stop);
        return (string)answer!["token"]!;
    }

    public async Task<int> CommitsWaitingAsync(string token, string source, string target, CancellationToken stop) =>
        (int)(await RepositoryAsync(HttpMethod.Get, $"compare/{target}...{source}?per_page=1", token, null, stop))!["ahead_by"]!;

    public async Task StartPromotionAsync(string token, Command command, string requestedBy, string request, CancellationToken stop)
    {
        var branch = (string)(await SendAsync(HttpMethod.Get, $"repos/{settings.Repository}", token, null, stop))!["default_branch"]!;
        await RepositoryAsync(HttpMethod.Post, $"{Workflow}/dispatches", token, new JsonObject
        {
            ["ref"] = branch,
            ["inputs"] = new JsonObject
            {
                ["target"] = command.Target, ["reason"] = command.Reason, ["requested_by"] = requestedBy, ["request"] = request,
            },
        }, stop);
    }

    /// <summary>How the started run ended, or null while it is still going.</summary>
    public async Task<(bool Succeeded, string Url)?> ResultAsync(string token, string request, CancellationToken stop)
    {
        var runs = await RepositoryAsync(HttpMethod.Get, $"{Workflow}/runs?event=workflow_dispatch&per_page=30", token, null, stop);
        var run = runs!["workflow_runs"]!.AsArray().FirstOrDefault(r => ((string?)r!["display_title"])?.Contains(request) == true);
        return run is null || (string?)run["status"] != "completed" ? null
            : ((string?)run["conclusion"] == "success", (string)run["html_url"]!);
    }

    public async Task<string?> PullRequestAsync(string token, Command command, CancellationToken stop)
    {
        var owner = settings.Repository.Split('/')[0];
        var pulls = await RepositoryAsync(HttpMethod.Get, $"pulls?state=open&base={command.Target}&head={owner}:{command.Source}", token, null, stop);
        return (string?)pulls!.AsArray().FirstOrDefault()?["html_url"];
    }

    private Task<JsonNode?> RepositoryAsync(HttpMethod method, string path, string token, JsonObject? body, CancellationToken stop) =>
        SendAsync(method, $"repos/{settings.Repository}/{path}", token, body, stop);

    private async Task<JsonNode?> SendAsync(HttpMethod method, string path, string token, JsonObject? body, CancellationToken stop)
    {
        using var request = new HttpRequestMessage(method, new Uri(settings.GitHubApi, path));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.Accept.ParseAdd("application/vnd.github+json");
        request.Headers.UserAgent.ParseAdd("auditbot");
        if (body is not null) request.Content = JsonContent.Create(body);
        using var response = await http.SendAsync(request, stop);
        if (!response.IsSuccessStatusCode)
            throw new HttpRequestException($"GitHub answered {(int)response.StatusCode} to {method} {path.Split('?')[0]}", null, response.StatusCode);
        var text = await response.Content.ReadAsStringAsync(stop);
        return text.Length == 0 ? null : JsonNode.Parse(text);
    }

    /// <summary>The App's own short-lived signature (RS256), good only for asking for a real token.</summary>
    private string AppToken()
    {
        var now = time.GetUtcNow().ToUnixTimeSeconds();
        static string Part(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var unsigned = Part("""{"alg":"RS256","typ":"JWT"}"""u8.ToArray()) + "." +
            Part(JsonSerializer.SerializeToUtf8Bytes(new { iat = now - 60, exp = now + 300, iss = settings.GitHubClientId }));
        using var key = RSA.Create();
        key.ImportFromPem(settings.GitHubPrivateKey);
        return unsigned + "." + Part(key.SignData(Encoding.ASCII.GetBytes(unsigned), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }
}
