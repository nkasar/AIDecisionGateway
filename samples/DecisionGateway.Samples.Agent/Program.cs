// Sample agent for the decision gateway. It runs the Phase 1 pilot scenarios the way an agent built on
// Microsoft.Extensions.AI would: sign in (Keycloak), exchange for a gateway token, discover tools through
// the gateway (MCP proxy + tools/visible), and let a chat "model" call them with UseDecisionGateway() in
// the function-invocation loop. The agent has no tool credentials and no network path to the tools.
//
// DEVELOPMENT ONLY: uses the throwaway test clients and users from appsettings.Development.json and
// deploy/keycloak/gateway-realm.json, and Keycloak's dev-only password-grant clients 'demo-cli' (password only) and
// 'demo-cli-mfa' (password plus the code of the user's seeded authenticator).
using System.Diagnostics;
using System.Net.Http.Json;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;
using System.Text.Json;
using DecisionGateway.Samples.Agent;
using DecisionGateway.Sdk;
using DecisionGateway.Sdk.ExtensionsAI;
using Microsoft.Extensions.AI;
using ModelContextProtocol.Client;

// Tracing: with OTEL_EXPORTER_OTLP_ENDPOINT set (compose sets it), each scenario is one trace that runs
// agent -> proxy -> PDP -> OpenFGA -> STS -> tool. View it in the Aspire dashboard (http://localhost:18888).
var agentSource = new ActivitySource("DecisionGateway.Samples.Agent");
using var tracing = Environment.GetEnvironmentVariable("OTEL_EXPORTER_OTLP_ENDPOINT") is { Length: > 0 }
    ? OpenTelemetry.Sdk.CreateTracerProviderBuilder()
        .ConfigureResource(r => r.AddService(Environment.GetEnvironmentVariable("OTEL_SERVICE_NAME") ?? "sample-agent"))
        .AddSource(agentSource.Name, GatewayToolGuard.ActivitySource.Name)
        .AddHttpClientInstrumentation()
        .AddOtlpExporter()
        .Build()
    : null;

var settings = Session.Settings;
var runId = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
var results = new List<(string Scenario, string Got, string Want, string Said)>();

await WaitForAsync(settings.McpUrl.Replace("/mcp", "/health"));

// ---- Pilot 1: invoice-assistant acting for alice (finance) -------------------------------------
await using (var alice = await Session.StartAsync("alice", "invoice-assistant"))
{
    Check("alice/invoice-assistant: tools offered", string.Join(",", alice.Tools.Select(t => t.Name).Order()), "email.send,invoices.get,payments.pay");
    await Run(alice, "show invoice INV-42", "invoices.get", new() { ["invoiceId"] = "INV-42" }, "ok");
    var pay1 = await Run(alice, "pay 500 USD on INV-42", "payments.pay", new() { ["invoiceId"] = "INV-42", ["amount"] = 500, ["currency"] = "USD" }, "ok", callId: $"pilot-pay-{runId}");
    var pay2 = await Run(alice, "same payment retried by the model", "payments.pay", new() { ["invoiceId"] = "INV-42", ["amount"] = 500, ["currency"] = "USD" }, "ok", callId: $"pilot-pay-{runId}");
    Check("alice/invoice-assistant: retry returned the same payment",
        Prop(pay2, "paymentId") is { } p && p == Prop(pay1, "paymentId") ? "same payment" : $"{Prop(pay1, "paymentId")} vs {Prop(pay2, "paymentId")}", "same payment");
    await Run(alice, "pay 1,200 USD on INV-42", "payments.pay", new() { ["invoiceId"] = "INV-42", ["amount"] = 1200, ["currency"] = "USD" }, GatewayToolOutcome.PendingApproval);
    await Run(alice, "pay 6,000 USD on INV-42 (over limit)", "payments.pay", new() { ["invoiceId"] = "INV-42", ["amount"] = 6000, ["currency"] = "USD" }, GatewayToolOutcome.Denied);
    await Run(alice, "email the remittance to ap@contoso.com", "email.send", new() { ["to"] = "ap@contoso.com", ["subject"] = "Remittance" }, "ok");
    await Run(alice, "email the remittance to billing@fabrikam.com", "email.send", new() { ["to"] = "billing@fabrikam.com", ["subject"] = "Remittance" }, GatewayToolOutcome.PendingApproval);
    await Run(alice, "export all contacts", "export_contacts", new(), "not_offered");
}

// ---- Pilot 1b: a payment that waits for a person (P2.2) -----------------------------------------
// The agent opts in to waiting (GatewayAgentOptions.ApprovalWait): the call pauses, bob approves it (here a
// scripted stand-in for bob clicking Approve in the admin portal), and the SAME call is resubmitted with the
// signed grant. Alice herself could not approve it (separation of duties).
await using (var alice = await Session.StartAsync("alice", "invoice-assistant", approvalWait: TimeSpan.FromSeconds(60)))
{
    var amount = 3000 + (int)(long.Parse(runId) % 1000);   // a fresh amount each run, so each run opens its own request
    var bob = new ApproverStandIn(settings, "bob");
    var approving = bob.ApproveAsync("payments.pay", "user:alice", amount, "INV-42 checked with treasury");
    var paid = await Run(alice, $"pay {amount} USD on INV-42 (waits for approval)", "payments.pay",
        new() { ["invoiceId"] = "INV-42", ["amount"] = amount, ["currency"] = "USD" }, "ok", callId: $"pilot-apr-{runId}");
    Check("bob approved it in the inbox", await approving, "Approved");
    Check("alice/invoice-assistant: paid after approval", $"{Prop(paid, "requestedFor")} {Prop(paid, "amount")}", $"user:alice {amount}");

    // Under the hood, step by step: no waiting, so the model hears "pending_approval" with the approval id...
    await using var manual = await Session.StartAsync("alice", "invoice-assistant");
    var payArgs = new Dictionary<string, object?> { ["invoiceId"] = "INV-42", ["amount"] = amount + 1, ["currency"] = "USD" };
    var held = await Run(manual, $"pay {amount + 1} USD on INV-42 (no waiting)", "payments.pay", payArgs, GatewayToolOutcome.PendingApproval);
    var approvalId = Prop(held, "approvalId")!;
    Check("alice cannot approve her own payment", await new ApproverStandIn(settings, "alice").TryApproveAsync(approvalId), "SEPARATION_OF_DUTIES");
    await new ApproverStandIn(settings, "bob").TryApproveAsync(approvalId);
    // ...and the app collects the grant itself and decides when to resume.
    var status = await manual.Gateway.WaitForApprovalAsync(approvalId, TimeSpan.FromSeconds(30));
    Check("app collects the grant", status?.Grant is null ? $"{status?.Status}" : "grant", "grant");
    using (GatewayCall.WithApprovalGrant(status!.Grant!))
    {
        await Run(manual, "same grant, different amount (4,999)", "payments.pay",
            new() { ["invoiceId"] = "INV-42", ["amount"] = 4999, ["currency"] = "USD" }, GatewayToolOutcome.Denied);
        await Run(manual, "resume the approved payment", "payments.pay", payArgs, "ok", callId: $"pilot-apr2-{runId}");
        await Run(manual, "replay the used grant", "payments.pay", payArgs, GatewayToolOutcome.Denied, callId: $"pilot-apr3-{runId}");
    }
}

// ---- Pilot 1c: limits (P2.4) -----------------------------------------------------------------------
// One task of the agent is one run (GatewayCall.BeginRun). invoice-assistant may spend 0.25 USD a run and an email
// costs 0.05 USD, so the 6th email in the run is refused: the model hears limit_exceeded and why, not an error.
await using (var alice = await Session.StartAsync("alice", "invoice-assistant"))
using (GatewayCall.BeginRun($"pilot-run-{runId}"))
{
    for (var i = 1; i <= 5; i++)
        await Run(alice, $"email statement copy {i} to ap@contoso.com", "email.send",
            new() { ["to"] = "ap@contoso.com", ["subject"] = $"Statement copy {i} {runId}" }, "ok");
    var over = await Run(alice, "email statement copy 6 (run budget spent)", "email.send",
        new() { ["to"] = "ap@contoso.com", ["subject"] = $"Statement copy 6 {runId}" }, GatewayToolOutcome.LimitExceeded);
    Check("alice/invoice-assistant: refused for the run's cost budget", FirstReason(over), "BUDGET.COST");
}

// ---- Pilot 1d: step-up (P2.3) ----------------------------------------------------------------------
// Payments are tier 3: they need an MFA sign-in from the last 10 minutes. alice signed in with her password only,
// so the gateway asks for step-up (RFC 9470: acr_values=mfa, max_age=600). Without a handler the model hears
// step_up_required; with GatewayAgentOptions.StepUp the app asks alice for her authenticator code, gets a new
// token, and the SDK tries the same call once more.
await using (var weak = await Session.StartAsync("alice", "invoice-assistant", mfa: false))
{
    await Run(weak, "show invoice INV-42 (password sign-in is enough)", "invoices.get", new() { ["invoiceId"] = "INV-42" }, "ok");
    var refused = await Run(weak, "pay 400 USD on INV-42 (password sign-in only)", "payments.pay",
        new() { ["invoiceId"] = "INV-42", ["amount"] = 400, ["currency"] = "USD" }, GatewayToolOutcome.StepUpRequired);
    Check("alice/invoice-assistant: told which sign-in is needed", $"{Prop(refused, "acr_values")} {Prop(refused, "max_age")}", "mfa 600");
}
var askedFor = "";
await using (var stepping = await Session.StartAsync("alice", "invoice-assistant", mfa: false,
    stepUp: (login, challenge) => { askedFor = $"{challenge.AcrValues} within {challenge.MaxAge} s"; login.Mfa = true; return true; }))
{
    var paid = await Run(stepping, "pay 400 USD on INV-42 (alice enters her code)", "payments.pay",
        new() { ["invoiceId"] = "INV-42", ["amount"] = 400, ["currency"] = "USD" }, "ok", callId: $"pilot-stepup-{runId}");
    Check("alice was asked to step up", askedFor, "mfa within 600 s");
    Check("alice/invoice-assistant: paid after step-up", $"{Prop(paid, "requestedFor")} {Prop(paid, "amount")}", "user:alice 400");
}

// ---- Pilot 1e: confirmation on the user's device (P2.3, CIBA) ------------------------------------
// alice isn't at the screen to sign in again. With GatewayAgentOptions.ConfirmOnDevice the SDK asks the gateway to
// send the exact call to her phone (Keycloak CIBA; the mock authenticator plays the phone), waits for her answer,
// and runs the same call once with the confirmation grant. Here a stand-in for alice taps Confirm, then Decline.
await using (var away = await Session.StartAsync("alice", "invoice-assistant", mfa: false, confirmOnDevice: TimeSpan.FromSeconds(60)))
{
    var phone = new PhoneStandIn(settings, "alice");
    var amount = 400 + (int)(long.Parse(runId) % 100);
    var tapping = phone.AnswerAsync("payments.pay", confirm: true);
    var paid = await Run(away, $"pay {amount} USD on INV-42 (alice confirms on her phone)", "payments.pay",
        new() { ["invoiceId"] = "INV-42", ["amount"] = amount, ["currency"] = "USD" }, "ok", callId: $"pilot-cf-{runId}");
    Check("alice's phone showed the payment", await tapping, "confirmed payments.pay");
    Check("alice/invoice-assistant: paid after confirmation", $"{Prop(paid, "requestedFor")} {Prop(paid, "amount")}", $"user:alice {amount}");

    var declining = phone.AnswerAsync("payments.pay", confirm: false);
    await Run(away, $"pay {amount + 1} USD on INV-42 (alice declines)", "payments.pay",
        new() { ["invoiceId"] = "INV-42", ["amount"] = amount + 1, ["currency"] = "USD" }, GatewayToolOutcome.StepUpDeclined, callId: $"pilot-cf2-{runId}");
    Check("alice declined it on her phone", await declining, "declined payments.pay");
}

// ---- Pilot 2: support-copilot acting for bob (support) -----------------------------------------
await using (var bob = await Session.StartAsync("bob", "support-copilot"))
{
    Check("bob/support-copilot: tools offered", string.Join(",", bob.Tools.Select(t => t.Name).Order()), "invoices.get,kb.search,tickets.create,tickets.get");
    // RAG filtering (P3.8): every article matches 'reset'; bob (support) sees only what he and support-copilot may read.
    var found = await Run(bob, "search the KB for 'reset' (decided in-process, hits filtered)", "kb.search", new() { ["query"] = "reset" }, "ok");
    Check("bob/support-copilot: KB hits filtered to what he and the agent may read", Articles(found), "KB-101,KB-204");
    // Tool results are checked before the model sees them (P3.4): the customer's card number is masked.
    var ticket = await Run(bob, "read ticket TCK-900 (the customer quotes a card)", "tickets.get", new() { ["ticketId"] = "TCK-900" }, "ok");
    var body = ticket.ValueKind == JsonValueKind.Object && ticket.TryGetProperty("ticket", out var tk) ? tk.GetProperty("body").GetString() ?? "" : ticket.ToString();
    Check("bob/support-copilot: card masked in the result", body.Contains("<CREDIT_CARD>") && !body.Contains("4111 1111") ? "masked" : "NOT masked: " + body, "masked");
    await Run(bob, "open a ticket in the support queue", "tickets.create", new() { ["queue"] = "support", ["title"] = "VPN down" }, "ok", callId: $"pilot-ticket-{runId}");
    await Run(bob, "open a ticket in the finance queue", "tickets.create", new() { ["queue"] = "finance", ["title"] = "Refund" }, GatewayToolOutcome.Denied);
    await Run(bob, "show invoice INV-77 (not his)", "invoices.get", new() { ["invoiceId"] = "INV-77" }, GatewayToolOutcome.Denied);
    await Run(bob, "pay an invoice (tool not granted)", "payments.pay", new() { ["invoiceId"] = "INV-42", ["amount"] = 10, ["currency"] = "USD" }, "not_offered");
}

// The same search for alice (finance): the finance article instead of the support one. Neither sees the incident
// runbook: support may read it, but support-copilot may not, and a filter keeps only what every agent in the chain may see.
await using (var aliceKb = await Session.StartAsync("alice", "support-copilot"))
{
    var found = await Run(aliceKb, "search the KB for 'reset'", "kb.search", new() { ["query"] = "reset" }, "ok");
    Check("alice/support-copilot: KB hits filtered to what she and the agent may read", Articles(found), "KB-101,KB-310");
}

// carol's consent for support-copilot has expired (P2.6): kb.search is still offered, so the call can ask her. The
// in-process check gets RequireConsent before the function runs, and the model is told where carol can allow it.
await using (var carol = await Session.StartAsync("carol", "support-copilot"))
{
    Check("carol/support-copilot: kb.search offered (consent is asked for, not hidden)", carol.Tools.Any(t => t.Name == "kb.search") ? "offered" : "hidden", "offered");
    var runsBefore = Session.KbSearchRuns;
    var asked = await Run(carol, "search the KB for 'printer'", "kb.search", new() { ["query"] = "printer" }, GatewayToolOutcome.ConsentRequired);
    Check("carol/support-copilot: kb.search never ran without consent", Session.KbSearchRuns == runsBefore ? "did not run" : "RAN", "did not run");
    Check("carol/support-copilot: the model is told where carol can allow it",
        asked.ValueKind == JsonValueKind.Object && asked.TryGetProperty("consentUrl", out var url) && url.GetString() is { } link
            ? link[link.IndexOf('#')..].Split("&task=")[0] : "no link",
        "#consent?agent=support-copilot&tool=kb.search");   // plus &task=, the agent's current task
}

// ---- DPoP (P2.8): invoice-assistant's token is bound to the key this agent instance holds --------
// Someone who captures the token on the way (a log, a proxy, a compromised tool) can't use it: every request needs a
// fresh proof signed with the agent's key, and a captured proof works once at most.
await using (var alice = await Session.StartAsync("alice", "invoice-assistant"))
{
    var token = await alice.Gateway.Tokens.GetTokenAsync();
    var key = alice.Gateway.Tokens.Key!;
    Check("alice/invoice-assistant: token bound to this instance's key",
        DecisionGateway.Abstractions.Dpop.ThumbprintOf(token) == key.Thumbprint ? "bound" : "not bound", "bound");

    using var thief = new HttpClient();
    string? nonce = null;   // the MCP proxy's DPoP-Nonce (P3.7), from its last answer
    async Task<string> CallMcp(string scheme, string? proof)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, settings.McpUrl)
        {
            Content = JsonContent.Create(new
            {
                jsonrpc = "2.0", id = 1, method = "initialize",
                @params = new { protocolVersion = "2025-06-18", capabilities = new { }, clientInfo = new { name = "thief", version = "1" } }
            })
        };
        req.Headers.Accept.ParseAdd("application/json");
        req.Headers.Accept.ParseAdd("text/event-stream");
        req.Headers.Authorization = new(scheme, token);
        if (proof is not null) req.Headers.Add("DPoP", proof);
        using var resp = await thief.SendAsync(req);
        if (resp.Headers.TryGetValues(DecisionGateway.Abstractions.Dpop.NonceHeader, out var n)) nonce = n.First();
        var error = System.Text.RegularExpressions.Regex.Match(resp.Headers.WwwAuthenticate.ToString(), "error=\"([^\"]+)\"").Groups[1].Value;
        return $"{(int)resp.StatusCode}{(error.Length > 0 ? " " + error : "")}";
    }
    Check("DPoP: stolen token sent as Bearer is refused", await CallMcp("Bearer", null), "401 invalid_token");
    Check("DPoP: stolen token without a proof is refused", await CallMcp("DPoP", null), "401 invalid_dpop_proof");
    using (var thiefKey = new DecisionGateway.Abstractions.DpopKey())
        Check("DPoP: stolen token with the thief's own key is refused",
            await CallMcp("DPoP", thiefKey.CreateProof("POST", settings.McpUrl, token)), "401 invalid_dpop_proof");
    // A proof signed without the proxy's current nonce (say, prepared in advance) is refused (P3.7).
    Check("DPoP: a proof without the proxy's nonce is refused", await CallMcp("DPoP", key.CreateProof("POST", settings.McpUrl, token)), "401 use_dpop_nonce");
    var captured = key.CreateProof("POST", settings.McpUrl, token, nonce: nonce);
    Check("DPoP: the agent's own request with its proof", await CallMcp("DPoP", captured), "200");
    Check("DPoP: the same proof replayed is refused", await CallMcp("DPoP", captured), "401 invalid_dpop_proof");
}

// ---- report-bot: autonomous, no user (client credentials) --------------------------------------
await using (var bot = await Session.StartAsync(null, "report-bot"))
{
    await Run(bot, "read invoice INV-42", "invoices.get", new() { ["invoiceId"] = "INV-42" }, "ok");
    await Run(bot, "read invoice INV-77", "invoices.get", new() { ["invoiceId"] = "INV-77" }, GatewayToolOutcome.Denied);
    await Run(bot, "pay an invoice (tier too low)", "payments.pay", new() { ["invoiceId"] = "INV-42", ["amount"] = 10, ["currency"] = "USD" }, "not_offered");

    // No direct path: the agent cannot reach a tool API even with a valid gateway token.
    string direct;
    try
    {
        using var probe = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
        using var req = new HttpRequestMessage(HttpMethod.Get, settings.DirectToolUrl);
        req.Headers.Authorization = new("Bearer", await bot.Gateway.Tokens.GetTokenAsync());
        using var resp = await probe.SendAsync(req);
        direct = $"reachable ({(int)resp.StatusCode})";
    }
    catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { direct = "unreachable"; }
    Check("report-bot: call invoices-api directly", direct, "unreachable");
}

// ---- Report -------------------------------------------------------------------------------------
var w = results.Max(r => r.Scenario.Length);
Console.WriteLine();
foreach (var r in results)
{
    Console.ForegroundColor = r.Got == r.Want ? ConsoleColor.Green : ConsoleColor.Red;
    Console.Write(r.Got == r.Want ? " ok  " : " NO  ");
    Console.ResetColor();
    Console.WriteLine($"{r.Scenario.PadRight(w)}  {r.Got}{(r.Got == r.Want ? "" : $" (expected {r.Want})")}");
    if (r.Said.Length > 0) Console.WriteLine($"     {"".PadRight(w)}  agent: {r.Said}");
}
var failed = results.Count(r => r.Got != r.Want);
Console.WriteLine();
Console.WriteLine(failed == 0
    ? $"All {results.Count} agent scenarios behaved as expected."
    : $"{failed} of {results.Count} agent scenarios did not behave as expected.");
return failed == 0 ? 0 : 1;

// ---- Helpers ------------------------------------------------------------------------------------

async Task<JsonElement> Run(Session s, string ask, string tool, Dictionary<string, object?> args, string want,
    string? callId = null, IEnumerable<AIFunction>? tools = null)
{
    callId ??= $"call-{Guid.NewGuid():N}";
    using var scenario = agentSource.StartActivity($"agent {s.Name}: {ask}");
    scenario?.SetTag("gateway.agent_session", s.Name);
    using var chat = new ScriptedChatClient(new ScriptedCall(tool, args, callId))
        .AsBuilder()
        .UseDecisionGateway(s.Gateway)
        .Build();
    var response = await chat.GetResponseAsync([new ChatMessage(ChatRole.User, ask)], new ChatOptions { Tools = [.. tools ?? s.Tools] });

    var result = response.Messages.SelectMany(m => m.Contents).OfType<FunctionResultContent>().FirstOrDefault();
    var got = result is null ? "not_offered"
        : GatewayToolOutcome.TryRead(result.Result, out var outcome) ? outcome.Status
        : result.Exception is not null ? "error: " + result.Exception.Message
        : "ok";
    results.Add(($"{s.Name}: {ask}", got, want, response.Text));
    return ToolResults.Json(result?.Result);
}

void Check(string scenario, string got, string want) => results.Add((scenario, got, want, ""));

static string? FirstReason(JsonElement e) =>
    e.ValueKind == JsonValueKind.Object && e.TryGetProperty("reasons", out var r) && r.ValueKind == JsonValueKind.Array && r.GetArrayLength() > 0
        ? r[0].GetProperty("code").GetString() : null;

/// <summary>The article ids in a kb.search result, in order: "KB-101,KB-204".</summary>
static string Articles(JsonElement e) =>
    e.ValueKind == JsonValueKind.Object && e.TryGetProperty("articles", out var a) && a.ValueKind == JsonValueKind.Array
        ? string.Join(",", a.EnumerateArray().Select(x => x.GetString()!.Split(' ')[0]))
        : "no articles: " + e;

static string? Prop(JsonElement e, string name) =>
    e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) ? v.ToString() : null;

async Task WaitForAsync(string url)
{
    using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(2) };
    for (var i = 0; i < 120; i++)
    {
        try { if ((await http.GetAsync(url)).IsSuccessStatusCode) return; } catch (Exception) { }
        await Task.Delay(1000);
    }
}

/// <summary>One agent identity (optionally acting for a user) with the tools the gateway offers it.</summary>
sealed class Session : IAsyncDisposable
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
    public static async Task<Session> StartAsync(string? user, string agent, TimeSpan? approvalWait = null, bool mfa = true,
                                                 Func<KeycloakDevLogin, DecisionGateway.Abstractions.StepUpChallenge, bool>? stepUp = null,
                                                 TimeSpan? confirmOnDevice = null)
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
        foreach (var f in LocalTools(gateway))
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
/// user would read off their phone). Keycloak accepts each code once, so an MFA sign-in is kept for the run.
/// </summary>
sealed class KeycloakDevLogin(string realmUrl, string user) : ISubjectTokenSource
{
    private static readonly HttpClient Http = new();
    private static readonly Dictionary<string, string> MfaTokens = [];
    private static readonly SemaphoreSlim MfaLock = new(1, 1);

    public bool Mfa { get; set; }

    public async ValueTask<string> GetSubjectTokenAsync(CancellationToken ct)
    {
        if (!Mfa) return await SignInAsync("demo-cli", null, ct);
        await MfaLock.WaitAsync(ct);
        try
        {
            if (MfaTokens.TryGetValue(user, out var token)) return token;
            for (var attempt = 0; ; attempt++)
            {
                try { return MfaTokens[user] = await SignInAsync("demo-cli-mfa", DevTotp.Code($"dev-only-totp-{user}-not-a-secret", DateTimeOffset.UtcNow), ct); }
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
static class DevTotp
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

/// <summary>
/// DEVELOPMENT ONLY: plays a person deciding in the admin portal's inbox (the same API the portal calls), signed
/// in through Keycloak's dev-only password grant with their authenticator code: approving a tier-3 call needs a
/// recent MFA sign-in. In real use a person clicks Approve.
/// </summary>
sealed class ApproverStandIn(Settings settings, string user)
{
    private static readonly HttpClient Http = new();
    private readonly KeycloakDevLogin _login = new(settings.KeycloakUrl, user) { Mfa = true };

    /// <summary>Waits for alice's payment of <paramref name="amount"/> to show up in the inbox, then approves it.</summary>
    public async Task<string> ApproveAsync(string tool, string subject, int amount, string note)
    {
        for (var i = 0; i < 120; i++)
        {
            var inbox = await SendAsync(HttpMethod.Get, "/v1/approvals?status=Pending");
            foreach (var a in inbox.EnumerateArray())
                if (a.GetProperty("tool").GetString() == tool && a.GetProperty("subject").GetString() == subject
                    && a.GetProperty("arguments").GetProperty("amount").GetDouble() == amount)
                    return (await SendAsync(HttpMethod.Post, $"/v1/approvals/{a.GetProperty("id").GetString()}:approve", new { note }))
                        .GetProperty("status").GetString()!;
            await Task.Delay(500);
        }
        return "never showed up";
    }

    /// <summary>Approves <paramref name="id"/>: "Approved", or the refusal code (e.g. SEPARATION_OF_DUTIES).</summary>
    public async Task<string> TryApproveAsync(string id)
    {
        var r = await SendAsync(HttpMethod.Post, $"/v1/approvals/{id}:approve", new { note = "ok" });
        return r.TryGetProperty("code", out var code) ? code.GetString()! : r.GetProperty("status").GetString()!;
    }

    private async Task<JsonElement> SendAsync(HttpMethod method, string path, object? body = null)
    {
        using var req = new HttpRequestMessage(method, settings.ApprovalsUrl + path);
        req.Headers.Authorization = new("Bearer", await _login.GetSubjectTokenAsync(default));
        if (body is not null) req.Content = JsonContent.Create(body);
        using var resp = await Http.SendAsync(req);
        return await resp.Content.ReadFromJsonAsync<JsonElement>();
    }
}

/// <summary>
/// DEVELOPMENT ONLY: plays a user tapping Confirm or Decline on their phone, through the mock authenticator's API. In real
/// use the user reads the request on their own device.
/// </summary>
sealed class PhoneStandIn(Settings settings, string user)
{
    private static readonly HttpClient Http = new();

    /// <summary>Waits for a request about <paramref name="tool"/> to reach the phone, then answers it.</summary>
    public async Task<string> AnswerAsync(string tool, bool confirm)
    {
        for (var i = 0; i < 240; i++)
        {
            var pending = await Http.GetFromJsonAsync<JsonElement>($"{settings.PhoneUrl}/api/requests?user={user}");
            foreach (var r in pending.EnumerateArray())
                if (r.GetProperty("bindingMessage").GetString()!.StartsWith(tool + "-", StringComparison.Ordinal))
                {
                    var answer = confirm ? "confirm" : "decline";
                    (await Http.PostAsync($"{settings.PhoneUrl}/api/requests/{r.GetProperty("id").GetString()}/{answer}", null)).EnsureSuccessStatusCode();
                    return $"{(confirm ? "confirmed" : "declined")} {tool}";
                }
            await Task.Delay(250);
        }
        return "never showed up";
    }
}

sealed record Settings(string StsUrl, string PdpUrl, string ProxyUrl, string McpUrl, string KeycloakUrl, string DirectToolUrl, string ApprovalsUrl, string PhoneUrl)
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
            Env("AGENT_PHONE_URL", "http://localhost:5800"));
    }
}
