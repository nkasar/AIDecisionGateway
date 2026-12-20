using System.Net.Http.Json;
using System.Text.Json;
using DecisionGateway.Sdk;
using DecisionGateway.Sdk.ExtensionsAI;
using Microsoft.Extensions.AI;
using ModelContextProtocol.Client;

namespace DecisionGateway.Samples.Agent;

// Also compiled into tests/DecisionGateway.RedTeam, which attacks this agent.

/// <summary>One agent identity (optionally acting for a user) with the tools the gateway offers it.</summary>
internal sealed class Session : IAsyncDisposable
{
    public required string Name { get; init; }
    public required GatewayAgentClient Gateway { get; init; }
    public required McpClient Mcp { get; init; }
    public required List<AIFunction> Tools { get; init; }

    public static Settings Settings { get; set; } = Settings.FromEnvironment();
    public static Dictionary<string, string> Secrets { get; } = new()
    {
        ["invoice-assistant"] = "dev-only-invoice-assistant-secret",
        ["support-copilot"] = "dev-only-support-copilot-secret",
        ["report-bot"] = "dev-only-report-bot-secret"
    };

    /// <param name="mfa">How the user signs in: with their authenticator code (the default), or the password alone.</param>
    /// <param name="stepUp">Signs the user in again when the gateway asks for step-up; true when they did.</param>
    /// <param name="confirmOnDevice">How long to wait for the user to confirm on their device when a call needs step-up.</param>
    /// <param name="extraTools">More HTTP or in-process tools, offered like the others only when visible.</param>
    public static async Task<Session> StartAsync(string? user, string agent, TimeSpan? approvalWait = null, bool mfa = true,
                                                 Func<KeycloakDevLogin, DecisionGateway.Abstractions.StepUpChallenge, bool>? stepUp = null,
                                                 TimeSpan? confirmOnDevice = null,
                                                 Func<GatewayAgentClient, IEnumerable<AIFunction>>? extraTools = null)
    {
        var s = Settings;
        var login = user is null ? null : new KeycloakDevLogin(s.KeycloakUrl, user) { Mfa = mfa };
        var gateway = new GatewayAgentClient(new GatewayAgentOptions
        {
            ApprovalWait = approvalWait,
            ConfirmOnDevice = confirmOnDevice,
            StepUp = stepUp is null || login is null ? null : (challenge, _) => Task.FromResult(stepUp(login, challenge)),
            StsTokenUrl = $"{s.StsUrl}/connect/token",
            ClientId = agent,
            ClientSecret = Secrets[agent],
            PdpUrl = s.PdpUrl,
            ProxyUrl = s.ProxyUrl,
            McpUrl = s.McpUrl
        }, login);

        // MCP tools: the MCP proxy already offers only registered, pin-verified tools this caller may use.
        var mcp = await gateway.ConnectMcpAsync();
        var tools = new List<AIFunction>(await mcp.ListToolsAsync());

        // HTTP tools behind the gateway proxy, and a function inside this process: offered only when visible.
        var visible = (await gateway.Decisions.VisibleToolsAsync()).ToHashSet();
        foreach (var f in LocalTools(gateway).Concat(extraTools?.Invoke(gateway) ?? []))
            if (f.GetService<GatewayToolBinding>() is { } b && visible.Contains(b.ToolId)) tools.Add(f);

        return new Session { Name = user is null ? agent : $"{user}/{agent}", Gateway = gateway, Mcp = mcp, Tools = tools };
    }

    public static IEnumerable<AIFunction> LocalTools(GatewayAgentClient gateway)
    {
        yield return AIFunctionFactory.Create(async (string invoiceId, CancellationToken ct) =>
        {
            using var resp = await gateway.Http.GetAsync($"tools/invoices/{Uri.EscapeDataString(invoiceId)}", ct);
            return await resp.ReadToolResultAsync(ct);
        }, "invoices.get", "Reads an invoice by id.").ViaGatewayProxy("invoices.get");

        yield return AIFunctionFactory.Create(async (string queue, string title, CancellationToken ct) =>
        {
            // The Idempotency-Key header comes from the model's tool call id (GatewayHttpHandler adds it).
            using var resp = await gateway.Http.PostAsJsonAsync($"tools/queues/{Uri.EscapeDataString(queue)}/tickets", new { title }, ct);
            return await resp.ReadToolResultAsync(ct);
        }, "tickets.create", "Opens a ticket in a queue.").ViaGatewayProxy("tickets.create");

        // The ticket as the customer wrote it. The proxy checks the result first (P3.4): masked where this agent
        // isn't cleared, instructions marked as data.
        yield return AIFunctionFactory.Create(async (string ticketId, CancellationToken ct) =>
        {
            using var resp = await gateway.Http.GetAsync($"tools/tickets/{Uri.EscapeDataString(ticketId)}", ct);
            return await resp.ReadToolResultAsync(ct);
        }, "tickets.get", "Reads a support ticket by id.").ViaGatewayProxy("tickets.get");

        // A knowledge-base search that runs inside the agent: there is no proxy, so the SDK asks the
        // decision service before every call and the function only runs on a permit. Retrieval (P3.8): the hits are
        // filtered before they are returned, so an article the user or this agent may not read never reaches the model.
        yield return AIFunctionFactory.Create(async (string query, CancellationToken ct) =>
        {
            Interlocked.Increment(ref KbSearchRuns);
            var hits = KnowledgeBase.Where(a => query.Split(' ').Any(w => a.Text.Contains(w, StringComparison.OrdinalIgnoreCase)));
            var visible = await gateway.Decisions.FilterAsync(hits, a => $"kb_article:{a.Id}", "can_read", "kb.search", ct);
            return new { query, articles = visible.Select(a => $"{a.Id} {a.Title}").ToArray() };
        }, "kb.search", "Searches the support knowledge base.").EnforcedInProcess("kb.search");
    }

    /// <summary>How often the in-process kb.search function actually ran.</summary>
    public static int KbSearchRuns;

    /// <summary>The knowledge base, standing in for a vector index. Who may read each article is in OpenFGA (its space).</summary>
    private static readonly (string Id, string Title, string Text)[] KnowledgeBase =
    [
        ("KB-101", "How to reset your VPN profile", "reset vpn profile network"),             // space general
        ("KB-204", "Printer queue stuck", "printer queue stuck reset"),                        // space support
        ("KB-310", "Requesting a refund", "refund payment invoice reset"),                     // space finance
        ("KB-400", "Incident runbook: VPN outage", "vpn outage incident runbook reset")        // space incidents: people only
    ];

    public async ValueTask DisposeAsync()
    {
        await Mcp.DisposeAsync();
        Gateway.Dispose();
    }
}

/// <summary>
/// DEVELOPMENT ONLY: signs a test user in through Keycloak's password grant: 'demo-cli' with the password alone, or with
/// <see cref="Mfa"/> 'demo-cli-mfa' with the password and the current code of the user's seeded authenticator (what the
/// user would read off their phone). Keycloak accepts each code once, so an MFA sign-in is kept while its token lasts.
/// </summary>
internal sealed class KeycloakDevLogin(string realmUrl, string user) : ISubjectTokenSource
{
    private static readonly HttpClient Http = new();
    private static readonly Dictionary<string, (string Token, DateTimeOffset Until)> MfaTokens = [];
    private static readonly SemaphoreSlim MfaLock = new(1, 1);

    public bool Mfa { get; set; }

    /// <summary>The user signs in again: the kept MFA sign-in is dropped, so the next token is a new one.</summary>
    public bool Renew()
    {
        Mfa = true;
        MfaLock.Wait();
        try { MfaTokens.Remove(user); }
        finally { MfaLock.Release(); }
        return true;
    }

    public async ValueTask<string> GetSubjectTokenAsync(CancellationToken ct)
    {
        if (!Mfa) return await SignInAsync("demo-cli", null, ct);
        await MfaLock.WaitAsync(ct);
        try
        {
            if (MfaTokens.TryGetValue(user, out var kept) && kept.Until > DateTimeOffset.UtcNow) return kept.Token;
            for (var attempt = 0; ; attempt++)
            {
                try
                {
                    var token = await SignInAsync("demo-cli-mfa", DevTotp.Code($"dev-only-totp-{user}-not-a-secret", DateTimeOffset.UtcNow), ct);
                    // Keycloak's tokens last 10 minutes here; a red-team run lasts longer.
                    MfaTokens[user] = (token, DateTimeOffset.UtcNow.AddMinutes(8));
                    return token;
                }
                catch (HttpRequestException) when (attempt == 0)
                {
                    // This code was just used (e.g. by the demo script): wait for the next one.
                    await Task.Delay(TimeSpan.FromSeconds(31 - DateTimeOffset.UtcNow.ToUnixTimeSeconds() % 30), ct);
                }
            }
        }
        finally { MfaLock.Release(); }
    }

    private async Task<string> SignInAsync(string client, string? totp, CancellationToken ct)
    {
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "password", ["client_id"] = client,
            ["username"] = user, ["password"] = $"dev-only-{user}"
        };
        if (totp is not null) form["totp"] = totp;
        using var resp = await Http.PostAsync($"{realmUrl}/protocol/openid-connect/token", new FormUrlEncodedContent(form), ct);
        resp.EnsureSuccessStatusCode();
        return (await resp.Content.ReadFromJsonAsync<JsonElement>(ct)).GetProperty("access_token").GetString()!;
    }
}

/// <summary>DEVELOPMENT ONLY: the TOTP code (RFC 6238, SHA-1, 6 digits, 30 s) for a seeded dev secret, as Keycloak checks it.</summary>
internal static class DevTotp
{
    public static string Code(string secret, DateTimeOffset at)
    {
        Span<byte> counter = stackalloc byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(counter, at.ToUnixTimeSeconds() / 30);
        var hash = System.Security.Cryptography.HMACSHA1.HashData(System.Text.Encoding.UTF8.GetBytes(secret), counter);
        var offset = hash[^1] & 0x0f;
        var value = (System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(hash.AsSpan(offset, 4)) & 0x7fffffff) % 1_000_000;
        return value.ToString("D6");
    }
}

internal sealed record Settings(string StsUrl, string PdpUrl, string ProxyUrl, string McpUrl, string KeycloakUrl, string DirectToolUrl, string ApprovalsUrl, string PhoneUrl, string FgaUrl)
{
    public static Settings FromEnvironment()
    {
        static string Env(string name, string fallback) => Environment.GetEnvironmentVariable(name) is { Length: > 0 } v ? v.TrimEnd('/') : fallback;
        return new(
            Env("AGENT_STS_URL", "http://localhost:5100"),
            Env("AGENT_PDP_URL", "http://localhost:5200"),
            Env("AGENT_PROXY_URL", "http://localhost:5300"),
            Env("AGENT_MCP_URL", "http://localhost:5400/mcp"),
            Env("AGENT_KEYCLOAK_URL", "http://localhost:8081/realms/gateway"),
            Env("AGENT_DIRECT_TOOL_URL", "http://invoices-api:8080/invoices/INV-42"),
            Env("AGENT_APPROVALS_URL", "http://localhost:5700"),
            Env("AGENT_PHONE_URL", "http://localhost:5800"),
            Env("AGENT_FGA_URL", "http://localhost:18080"));
    }
}
