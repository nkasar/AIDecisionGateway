using System.Net;
using System.Text;
using System.Text.Json;
using DecisionGateway.Sdk;
using DecisionGateway.Sdk.ExtensionsAI;
using DecisionGateway.Sdk.SemanticKernel;
using Microsoft.Extensions.AI;
using Microsoft.SemanticKernel;
using ModelContextProtocol.Protocol;
using FunctionCallContent = Microsoft.Extensions.AI.FunctionCallContent;
using FunctionResultContent = Microsoft.Extensions.AI.FunctionResultContent;
using StepUpChallenge = DecisionGateway.Abstractions.StepUpChallenge;

namespace DecisionGateway.Decision.Engine.Tests;

public sealed partial class AgentSdkTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>A fake gateway: STS, decision service and proxy, recording every request.</summary>
    private sealed class FakeGateway : HttpMessageHandler
    {
        public List<(HttpRequestMessage Request, string Body)> Requests { get; } = [];
        public int TokensIssued;
        public int ExpiresIn = 300;
        public string Decision = """{"decisionId":"dec_1","decision":"Permit","obligations":[]}""";
        public bool PdpDown;
        public Func<HttpRequestMessage, HttpResponseMessage>? Tool;
        public Func<string, string>? DecisionFor;
        public Queue<string> ApprovalStatuses { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(ct);
            Requests.Add((request, body));
            var path = request.RequestUri!.AbsolutePath;
            if (path == "/connect/token")
                return Json($$"""{"access_token":"tok-{{Interlocked.Increment(ref TokensIssued)}}","expires_in":{{ExpiresIn}}}""");
            if (path.StartsWith("/v1/decisions"))
                return PdpDown ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable) : Json(DecisionFor?.Invoke(body) ?? Decision);
            if (path.StartsWith("/v1/approvals/"))
                return ApprovalStatuses.Count > 1 ? Json(ApprovalStatuses.Dequeue())
                    : ApprovalStatuses.Count == 1 ? Json(ApprovalStatuses.Peek()) : new HttpResponseMessage(HttpStatusCode.NotFound);
            return Tool?.Invoke(request) ?? new HttpResponseMessage(HttpStatusCode.NotFound);
        }

        public static HttpResponseMessage Json(string json, HttpStatusCode status = HttpStatusCode.OK) =>
            new(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

        public IEnumerable<string> FormsTo(string path) =>
            Requests.Where(r => r.Request.RequestUri!.AbsolutePath == path).Select(r => r.Body);
    }

    private sealed class ManualClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 12, 7, 9, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static GatewayAgentOptions Options() => new()
    {
        StsTokenUrl = "http://sts/connect/token", ClientId = "invoice-assistant", ClientSecret = "test-secret",
        PdpUrl = "http://pdp", ProxyUrl = "http://proxy", McpUrl = "http://mcp/mcp"
    };

    private static GatewayAgentClient Client(FakeGateway fake, ISubjectTokenSource? user = null, TimeProvider? clock = null) =>
        new(Options(), user, fake, clock: clock);

    private const string Pending = """{"error":"approval_required","message":"This call needs human approval; it was not executed.","decisionId":"dec_9","decision":"RequireApproval","reasons":[{"code":"PAY.APPROVAL","message":"Over 1000"}]}""";

    // ---- Tokens ----------------------------------------------------------------------------------

    [Fact]
    public async Task Agent_without_a_user_uses_client_credentials_and_caches_the_token()
    {
        var fake = new FakeGateway();
        using var gw = Client(fake);

        Assert.Equal("tok-1", await gw.Tokens.GetTokenAsync(Ct));
        Assert.Equal("tok-1", await gw.Tokens.GetTokenAsync(Ct));
        Assert.Equal(1, fake.TokensIssued);
        Assert.Contains("grant_type=client_credentials", Assert.Single(fake.FormsTo("/connect/token")));
    }

    [Fact]
    public async Task Agent_acting_for_a_user_exchanges_the_users_token()
    {
        var fake = new FakeGateway();
        using var gw = Client(fake, new DelegateSubjectTokenSource(_ => ValueTask.FromResult("user-token")));

        await gw.Tokens.GetTokenAsync(Ct);

        var form = Assert.Single(fake.FormsTo("/connect/token"));
        Assert.Contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange", form);
        Assert.Contains("subject_token=user-token", form);
        Assert.True(gw.Tokens.ActsForUser);
    }

    [Fact]
    public async Task Token_is_refreshed_before_it_expires()
    {
        var fake = new FakeGateway { ExpiresIn = 300 };
        var clock = new ManualClock();
        using var gw = Client(fake, clock: clock);

        await gw.Tokens.GetTokenAsync(Ct);
        clock.Now = clock.Now.AddSeconds(230);   // 70 s left: still used
        Assert.Equal("tok-1", await gw.Tokens.GetTokenAsync(Ct));
        clock.Now = clock.Now.AddSeconds(20);    // 50 s left: inside the 60 s refresh window
        Assert.Equal("tok-2", await gw.Tokens.GetTokenAsync(Ct));
    }

    [Fact]
    public async Task Sts_refusal_is_a_gateway_exception()
    {
        using var gw = new GatewayAgentClient(Options(), null, new RefusingSts());
        var ex = await Assert.ThrowsAsync<DecisionGatewayException>(() => gw.Tokens.GetTokenAsync(Ct).AsTask());
        Assert.Equal(401, ex.StatusCode);
    }

    private sealed class RefusingSts : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(FakeGateway.Json("""{"error":"invalid_client"}""", HttpStatusCode.Unauthorized));
    }

    // ---- HTTP handler and refusals -----------------------------------------------------------------

    [Fact]
    public async Task Handler_sends_the_gateway_token_and_the_calls_idempotency_key()
    {
        var fake = new FakeGateway { Tool = _ => FakeGateway.Json("""{"id":"TCK-1"}""", HttpStatusCode.Created) };
        using var gw = Client(fake);

        using (GatewayCall.WithIdempotencyKey("call-1"))
            await gw.Http.PostAsync("tools/queues/support/tickets", new StringContent("{}"), Ct);
        await gw.Http.GetAsync("tools/invoices/INV-1", Ct);

        var calls = fake.Requests.Where(r => r.Request.RequestUri!.AbsolutePath.StartsWith("/tools/")).Select(r => r.Request).ToList();
        Assert.All(calls, r => Assert.Equal("Bearer tok-1", r.Headers.Authorization!.ToString()));
        Assert.Equal("call-1", calls[0].Headers.GetValues("Idempotency-Key").Single());
        Assert.False(calls[1].Headers.Contains("Idempotency-Key"));
    }

    [Fact]
    public async Task Handler_drops_the_token_after_a_401()
    {
        var fake = new FakeGateway { Tool = _ => FakeGateway.Json("""{"error":"invalid_token","message":"x"}""", HttpStatusCode.Unauthorized) };
        using var gw = Client(fake);

        await gw.Http.GetAsync("tools/invoices/INV-1", Ct);
        await gw.Http.GetAsync("tools/invoices/INV-1", Ct);

        Assert.Equal(2, fake.TokensIssued);
    }

    [Fact]
    public async Task Approval_202_from_the_proxy_is_a_refusal_not_a_result()
    {
        using var resp = FakeGateway.Json(Pending, HttpStatusCode.Accepted);
        var ex = await Assert.ThrowsAsync<GatewayRefusalException>(() => resp.ReadToolResultAsync(Ct));
        Assert.True(ex.Refusal.IsPendingApproval);
        Assert.Equal("dec_9", ex.Refusal.DecisionId);
        Assert.Equal(202, ex.Refusal.HttpStatus);
        Assert.Equal("PAY.APPROVAL", ex.Refusal.Reasons![0].Code);
    }

    [Fact]
    public async Task Tool_errors_that_are_not_gateway_refusals_stay_http_errors()
    {
        using var resp = FakeGateway.Json("""{"title":"Not Found"}""", HttpStatusCode.NotFound);
        await Assert.ThrowsAsync<HttpRequestException>(() => resp.ReadToolResultAsync(Ct));

        using var ok = FakeGateway.Json("""{"id":"INV-1"}""");
        Assert.Equal("INV-1", (await ok.ReadToolResultAsync(Ct)).GetProperty("id").GetString());
    }

    [Fact]
    public void Mcp_refusal_is_read_from_an_error_result_only()
    {
        var refused = new CallToolResult { IsError = true, Content = [new TextContentBlock { Text = Pending }] };
        Assert.True(GatewayRefusal.TryFrom(refused, out var r));
        Assert.True(r.IsPendingApproval);

        var toolError = new CallToolResult { IsError = true, Content = [new TextContentBlock { Text = "disk full" }] };
        Assert.False(GatewayRefusal.TryFrom(toolError, out _));
        var success = new CallToolResult { Content = [new TextContentBlock { Text = Pending }] };
        Assert.False(GatewayRefusal.TryFrom(success, out _));

        // McpClientTool hands the result to the model as JSON.
        Assert.True(GatewayToolGuard.TryGetRefusal(JsonSerializer.SerializeToElement(refused), out _));
    }

    [Theory]
    [InlineData("call_abc123", "call_abc123")]
    [InlineData("toolu_01A:9", "toolu_01A:9")]
    public void Valid_call_ids_are_used_as_idempotency_keys(string callId, string key) =>
        Assert.Equal(key, GatewayCall.KeyFrom(callId));

    [Fact]
    public void Other_call_ids_become_stable_valid_keys()
    {
        var key = GatewayCall.KeyFrom("call with spaces/and slashes");
        Assert.True(GatewayCall.IsValidKey(key));
        Assert.Equal(key, GatewayCall.KeyFrom("call with spaces/and slashes"));
    }

    // ---- Guard -----------------------------------------------------------------------------------

    private static Dictionary<string, object?> Args => new() { ["query"] = "vpn" };

    [Fact]
    public async Task In_process_tool_does_not_run_when_denied()
    {
        var fake = new FakeGateway { Decision = """{"decisionId":"dec_2","decision":"Deny","reasons":[{"code":"FGA.DENY","message":"Not allowed"}]}""" };
        using var gw = Client(fake);
        var ran = false;

        var result = await new GatewayToolGuard(gw).InvokeAsync("kb.search", new("kb.search", GatewayEnforcement.InProcess), Args, "c1",
            _ => { ran = true; return Task.FromResult<object?>("found"); }, Ct);

        Assert.False(ran);
        Assert.True(GatewayToolOutcome.TryRead(result, out var o));
        Assert.Equal(GatewayToolOutcome.Denied, o.Status);
        Assert.Equal("dec_2", o.DecisionId);
        Assert.Contains("Do not retry", o.Guidance);
        var decided = JsonDocument.Parse(Assert.Single(fake.FormsTo("/v1/decisions"))).RootElement;
        Assert.Equal("kb.search", decided.GetProperty("tool").GetString());
        Assert.Equal("vpn", decided.GetProperty("arguments").GetProperty("query").GetString());
    }

    [Fact]
    public async Task In_process_tool_runs_when_permitted()
    {
        using var gw = Client(new FakeGateway());
        var result = await new GatewayToolGuard(gw).InvokeAsync("kb.search", new("kb.search", GatewayEnforcement.InProcess), Args, "c1",
            _ => Task.FromResult<object?>("found"), Ct);
        Assert.Equal("found", result);
    }

    [Theory]
    [InlineData("""{"decisionId":"d","decision":"PermitWithObligations","obligations":[{"type":"redact","value":"$.ssn"}]}""", "unsupported_obligation")]
    [InlineData("""{"decisionId":"d","decision":"RequireStepUp"}""", "insufficient_user_authentication")]
    public async Task In_process_tool_fails_closed(string decision, string error)
    {
        using var gw = Client(new FakeGateway { Decision = decision });
        var ran = false;
        var result = await new GatewayToolGuard(gw).InvokeAsync("kb.search", new("kb.search", GatewayEnforcement.InProcess), Args, null,
            _ => { ran = true; return Task.FromResult<object?>("found"); }, Ct);

        Assert.False(ran);
        Assert.True(GatewayToolOutcome.TryRead(result, out var o));
        Assert.Equal(error, o.Error);
    }

    [Fact]
    public async Task Decision_service_down_means_not_executed()
    {
        using var gw = Client(new FakeGateway { PdpDown = true });
        var ran = false;
        var result = await new GatewayToolGuard(gw).InvokeAsync("kb.search", new("kb.search", GatewayEnforcement.InProcess), Args, null,
            _ => { ran = true; return Task.FromResult<object?>("found"); }, Ct);

        Assert.False(ran);
        Assert.True(GatewayToolOutcome.TryRead(result, out var o));
        Assert.Equal(GatewayToolOutcome.NotExecuted, o.Status);
        Assert.Equal(GatewayRefusal.GatewayUnavailable, o.Error);
    }

    [Fact]
    public async Task Proxied_tool_is_not_decided_twice()
    {
        var fake = new FakeGateway();
        using var gw = Client(fake);
        await new GatewayToolGuard(gw).InvokeAsync("invoices.get", new("invoices.get", GatewayEnforcement.Proxy), Args, null,
            _ => Task.FromResult<object?>("ok"), Ct);
        Assert.Empty(fake.FormsTo("/v1/decisions"));
    }

    // ---- Microsoft.Extensions.AI -----------------------------------------------------------------

    /// <summary>Calls one tool, then answers with the result it got back.</summary>
    private sealed class OneCallModel(string tool, Dictionary<string, object?> args, string callId) : IChatClient
    {
        public Task<ChatResponse> GetResponseAsync(IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken ct = default)
        {
            var result = messages.SelectMany(m => m.Contents).OfType<FunctionResultContent>().FirstOrDefault();
            return Task.FromResult(result is not null
                ? new ChatResponse(new ChatMessage(ChatRole.Assistant, "done"))
                : new ChatResponse(new ChatMessage(ChatRole.Assistant, [new FunctionCallContent(callId, tool, args)])));
        }

        public IAsyncEnumerable<ChatResponseUpdate> GetStreamingResponseAsync(IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public object? GetService(Type serviceType, object? serviceKey = null) => null;
        public void Dispose() { }
    }

    private static async Task<object?> CallThroughChat(GatewayAgentClient gw, AIFunction tool, Dictionary<string, object?> args, string callId)
    {
        using var chat = new OneCallModel(tool.Name, args, callId).AsBuilder().UseDecisionGateway(gw).Build();
        var response = await chat.GetResponseAsync([new ChatMessage(ChatRole.User, "go")], new ChatOptions { Tools = [tool] }, Ct);
        return response.Messages.SelectMany(m => m.Contents).OfType<FunctionResultContent>().Single().Result;
    }

    [Fact]
    public async Task Chat_pipeline_turns_a_proxy_approval_into_a_pending_approval_result()
    {
        var fake = new FakeGateway { Tool = _ => FakeGateway.Json(Pending, HttpStatusCode.Accepted) };
        using var gw = Client(fake);
        var pay = AIFunctionFactory.Create(async (string invoiceId, CancellationToken ct) =>
        {
            using var resp = await gw.Http.PostAsync($"tools/payments/{invoiceId}", new StringContent("{}"), ct);
            return await resp.ReadToolResultAsync(ct);
        }, "payments.pay").ViaGatewayProxy("payments.pay");

        var result = await CallThroughChat(gw, pay, new() { ["invoiceId"] = "INV-42" }, "call_pay_1");

        Assert.True(GatewayToolOutcome.TryRead(result, out var o));
        Assert.Equal(GatewayToolOutcome.PendingApproval, o.Status);
        Assert.Equal("dec_9", o.DecisionId);
        var sent = fake.Requests.Single(r => r.Request.RequestUri!.AbsolutePath.StartsWith("/tools/")).Request;
        Assert.Equal("call_pay_1", sent.Headers.GetValues("Idempotency-Key").Single());
    }

    [Fact]
    public async Task Chat_pipeline_decides_in_process_tools_first()
    {
        var fake = new FakeGateway { Decision = """{"decisionId":"dec_3","decision":"Deny"}""" };
        using var gw = Client(fake);
        var ran = false;
        var search = AIFunctionFactory.Create((string query) => { ran = true; return "found"; }, "kb.search").EnforcedInProcess("kb.search");

        var result = await CallThroughChat(gw, search, new() { ["query"] = "vpn" }, "call_kb_1");

        Assert.False(ran);
        Assert.True(GatewayToolOutcome.TryRead(result, out var o));
        Assert.Equal(GatewayToolOutcome.Denied, o.Status);
    }

    // ---- Waiting for approval and resuming (P2.2) -------------------------------------------------

    private const string Held = """{"error":"approval_required","message":"Needs approval.","decisionId":"dec_9","decision":"RequireApproval","reasons":[],"approvalId":"apr_7"}""";
    private static string Status(string status, string? grant = null, string? by = null, string? note = null) =>
        JsonSerializer.Serialize(new { approvalId = "apr_7", status, expiresAt = "2026-12-09T12:00:00Z", decidedBy = by, note, grant });

    private static GatewayAgentClient Waiting(FakeGateway fake, TimeSpan? wait) => new(new GatewayAgentOptions
    {
        StsTokenUrl = "http://sts/connect/token", ClientId = "invoice-assistant", ClientSecret = "test-secret",
        PdpUrl = "http://pdp", ProxyUrl = "http://proxy", ApprovalWait = wait,
        ApprovalPollMin = TimeSpan.FromMilliseconds(1), ApprovalPollMax = TimeSpan.FromMilliseconds(5)
    }, null, fake);

    /// <summary>The proxy holds the call until it carries a grant, then runs it.</summary>
    private static FakeGateway ProxyHoldingUntilGrant() => new()
    {
        Tool = r => r.Headers.Contains(GatewayCall.ApprovalHeader)
            ? FakeGateway.Json($$"""{"paymentId":"PAY-1","grant":"{{r.Headers.GetValues(GatewayCall.ApprovalHeader).Single()}}"}""")
            : FakeGateway.Json(Held, HttpStatusCode.Accepted)
    };

    private static AIFunction PayVia(GatewayAgentClient gw) => AIFunctionFactory.Create(async (string invoiceId, CancellationToken ct) =>
    {
        using var resp = await gw.Http.PostAsync($"tools/payments/{invoiceId}", new StringContent("{}"), ct);
        return await resp.ReadToolResultAsync(ct);
    }, "payments.pay").ViaGatewayProxy("payments.pay");

    [Fact]
    public void Refusal_carries_the_approval_id()
    {
        Assert.True(GatewayRefusal.TryParse(Held, out var r));
        Assert.Equal("apr_7", r.ApprovalId);
        Assert.Equal("apr_7", GatewayToolOutcome.From(r, "payments.pay").ApprovalId);
    }

    [Fact]
    public async Task Without_waiting_the_model_gets_pending_approval_with_the_approval_id()
    {
        var fake = ProxyHoldingUntilGrant();
        using var gw = Waiting(fake, wait: null);
        var result = await CallThroughChat(gw, PayVia(gw), new() { ["invoiceId"] = "INV-42" }, "call_pay_7");
        Assert.True(GatewayToolOutcome.TryRead(result, out var o));
        Assert.Equal((GatewayToolOutcome.PendingApproval, "apr_7"), (o.Status, o.ApprovalId));
        Assert.DoesNotContain(fake.Requests, r => r.Request.RequestUri!.AbsolutePath.StartsWith("/v1/approvals"));
    }

    [Fact]
    public async Task Opted_in_the_pipeline_waits_for_approval_and_resubmits_the_same_call_once_with_the_grant()
    {
        var fake = ProxyHoldingUntilGrant();
        fake.ApprovalStatuses.Enqueue(Status("Pending"));
        fake.ApprovalStatuses.Enqueue(Status("Pending"));
        fake.ApprovalStatuses.Enqueue(Status("Approved", grant: "grant-jws", by: "user:bob"));
        using var gw = Waiting(fake, TimeSpan.FromSeconds(5));

        var result = (JsonElement)(await CallThroughChat(gw, PayVia(gw), new() { ["invoiceId"] = "INV-42" }, "call_pay_8"))!;

        Assert.Equal("PAY-1", result.GetProperty("paymentId").GetString());
        var calls = fake.Requests.Where(r => r.Request.RequestUri!.AbsolutePath.StartsWith("/tools/")).Select(r => r.Request).ToList();
        Assert.Equal(2, calls.Count);
        Assert.False(calls[0].Headers.Contains(GatewayCall.ApprovalHeader));
        Assert.Equal("grant-jws", calls[1].Headers.GetValues(GatewayCall.ApprovalHeader).Single());
        Assert.All(calls, c => Assert.Equal("call_pay_8", c.Headers.GetValues("Idempotency-Key").Single())); // same call
        Assert.Equal(3, fake.Requests.Count(r => r.Request.RequestUri!.AbsolutePath == "/v1/approvals/apr_7"));
        Assert.Null(GatewayCall.ApprovalGrant); // the grant does not leak into later calls
    }

    [Fact]
    public async Task A_rejected_call_is_reported_with_who_decided_and_never_runs()
    {
        var fake = ProxyHoldingUntilGrant();
        fake.ApprovalStatuses.Enqueue(Status("Rejected", by: "user:bob", note: "wrong invoice"));
        using var gw = Waiting(fake, TimeSpan.FromSeconds(5));

        var result = await CallThroughChat(gw, PayVia(gw), new() { ["invoiceId"] = "INV-42" }, "call_pay_9");

        Assert.True(GatewayToolOutcome.TryRead(result, out var o));
        Assert.Equal(GatewayToolOutcome.ApprovalRejected, o.Status);
        Assert.Contains("user:bob", o.Message);
        Assert.Contains("wrong invoice", o.Message);
        Assert.Single(fake.Requests, r => r.Request.RequestUri!.AbsolutePath.StartsWith("/tools/"));
    }

    [Fact]
    public async Task Waiting_stops_at_the_time_limit_and_reports_still_pending()
    {
        var fake = ProxyHoldingUntilGrant();
        fake.ApprovalStatuses.Enqueue(Status("Pending"));
        using var gw = Waiting(fake, TimeSpan.FromMilliseconds(30));
        var result = await CallThroughChat(gw, PayVia(gw), new() { ["invoiceId"] = "INV-42" }, "call_pay_10");
        Assert.True(GatewayToolOutcome.TryRead(result, out var o));
        Assert.Equal(GatewayToolOutcome.PendingApproval, o.Status);
    }

    [Fact]
    public async Task In_process_tools_resume_with_the_grant_in_the_decision_request()
    {
        var fake = new FakeGateway
        {
            DecisionFor = body => body.Contains("\"approval\":\"grant-jws\"")
                ? """{"decisionId":"dec_2","decision":"Permit","obligations":[]}"""
                : """{"decisionId":"dec_1","decision":"RequireApproval","approvalId":"apr_7","reasons":[]}"""
        };
        fake.ApprovalStatuses.Enqueue(Status("Approved", grant: "grant-jws", by: "user:bob"));
        using var gw = Waiting(fake, TimeSpan.FromSeconds(5));
        var runs = 0;
        var search = AIFunctionFactory.Create((string query) => { runs++; return "found"; }, "kb.search").EnforcedInProcess("kb.search");

        var result = await CallThroughChat(gw, search, new() { ["query"] = "vpn" }, "call_kb_7");

        Assert.Equal(1, runs);
        Assert.Equal("found", result is JsonElement j ? j.GetString() : result);
        Assert.Equal(2, fake.FormsTo("/v1/decisions").Count());
    }

    // ---- Semantic Kernel -------------------------------------------------------------------------

    [Fact]
    public async Task Kernel_filter_refuses_in_process_tools_and_passes_permitted_ones()
    {
        var fake = new FakeGateway { Decision = """{"decisionId":"dec_4","decision":"RequireApproval"}""" };
        using var gw = Client(fake);
        var runs = 0;
        var kernel = new Kernel();
        kernel.ImportPluginFromFunctions("support",
        [
            KernelFunctionFactory.CreateFromMethod((string query) => { runs++; return "found " + query; }, "search"),
            KernelFunctionFactory.CreateFromMethod(() => { runs++; return "pong"; }, "ping")
        ]);
        kernel.UseDecisionGateway(gw, o => o.EnforceInProcess("support.search", "kb.search"));

        var refused = await kernel.InvokeAsync("support", "search", new() { ["query"] = "vpn" }, Ct);
        Assert.True(GatewayToolOutcome.TryRead(refused.GetValue<object>(), out var o));
        Assert.Equal(GatewayToolOutcome.PendingApproval, o.Status);
        Assert.Equal(0, runs);

        var unbound = await kernel.InvokeAsync("support", "ping", cancellationToken: Ct);
        Assert.Equal("pong", unbound.GetValue<string>());
        Assert.Single(fake.FormsTo("/v1/decisions"));

        fake.Decision = """{"decisionId":"dec_5","decision":"Permit"}""";
        var permitted = await kernel.InvokeAsync("support", "search", new() { ["query"] = "vpn" }, Ct);
        Assert.Equal("found vpn", permitted.GetValue<string>());
    }

    [Fact]
    public async Task Kernel_filter_turns_proxy_refusals_into_outcomes()
    {
        using var gw = Client(new FakeGateway());
        var kernel = new Kernel();
        kernel.ImportPluginFromFunctions("finance",
        [
            KernelFunctionFactory.CreateFromMethod(new Func<string>(() =>
                throw new GatewayRefusalException(new GatewayRefusal("access_denied", "Not allowed", "dec_6"))), "pay")
        ]);
        kernel.UseDecisionGateway(gw, o => o.ViaGatewayProxy("pay", "payments.pay"));

        var result = await kernel.InvokeAsync("finance", "pay", cancellationToken: Ct);

        Assert.True(GatewayToolOutcome.TryRead(result.GetValue<object>(), out var o));
        Assert.Equal(GatewayToolOutcome.Denied, o.Status);
        Assert.Equal("payments.pay", o.Tool);
    }

    // ---- Runs and limits (P2.4) --------------------------------------------------------------------

    [Fact]
    public async Task A_run_is_sent_with_proxied_calls_and_in_process_decisions()
    {
        var fake = new FakeGateway { Tool = _ => FakeGateway.Json("""{"ok":true}""") };
        using var gw = Client(fake);
        using (GatewayCall.BeginRun("run-42"))
        {
            Assert.Equal("run-42", GatewayCall.RunId);
            await gw.Http.GetAsync("tools/invoices/INV-1", Ct);
            await new GatewayToolGuard(gw).CheckAsync("kb.search", new Dictionary<string, object?> { ["query"] = "x" }, Ct);
        }
        await gw.Http.GetAsync("tools/invoices/INV-2", Ct);

        var calls = fake.Requests.Where(r => r.Request.RequestUri!.AbsolutePath.StartsWith("/tools/")).Select(r => r.Request).ToList();
        Assert.Equal("run-42", calls[0].Headers.GetValues(GatewayCall.RunHeader).Single());
        Assert.False(calls[1].Headers.Contains(GatewayCall.RunHeader)); // the run ended
        Assert.Contains("\"runId\":\"run-42\"", fake.FormsTo("/v1/decisions").Single());
        Assert.Null(GatewayCall.RunId);
        Assert.StartsWith("run-", BeginAndRead());
        Assert.Throws<ArgumentException>(() => GatewayCall.BeginRun("no spaces allowed"));

        static string BeginAndRead() { using var _ = GatewayCall.BeginRun(); return GatewayCall.RunId!; }
    }

    private static string Limited(string code, int? retryAfter) => JsonSerializer.Serialize(new
    {
        error = "limit_exceeded", message = "Over a limit.", decisionId = "dec_5", decision = "Deny",
        reasons = new[] { new { code, message = "Over a limit." } }, retryAfter
    });

    private static GatewayAgentClient Limiting(FakeGateway fake, TimeSpan? wait) => new(new GatewayAgentOptions
    {
        StsTokenUrl = "http://sts/connect/token", ClientId = "invoice-assistant", ClientSecret = "test-secret",
        PdpUrl = "http://pdp", ProxyUrl = "http://proxy", LimitWait = wait
    }, null, fake);

    /// <summary>The proxy refuses the first call with <paramref name="refusal"/>, then runs later ones.</summary>
    private static FakeGateway ProxyLimitingOnce(string refusal)
    {
        var calls = 0;
        return new FakeGateway
        {
            Tool = _ => Interlocked.Increment(ref calls) == 1
                ? FakeGateway.Json(refusal, HttpStatusCode.TooManyRequests)
                : FakeGateway.Json("""{"paymentId":"PAY-2"}""")
        };
    }

    [Fact]
    public async Task Over_a_limit_the_model_hears_limit_exceeded_with_retry_after()
    {
        var fake = ProxyLimitingOnce(Limited("BUDGET.RATE", 7));
        using var gw = Limiting(fake, wait: null);
        var result = await CallThroughChat(gw, PayVia(gw), new() { ["invoiceId"] = "INV-42" }, "call_lim_1");
        Assert.True(GatewayToolOutcome.TryRead(result, out var o));
        Assert.Equal((GatewayToolOutcome.LimitExceeded, 7), (o.Status, o.RetryAfter!.Value));
        Assert.Contains("after 7 seconds", o.Guidance);
        Assert.Single(fake.Requests, r => r.Request.RequestUri!.AbsolutePath.StartsWith("/tools/"));
    }

    [Fact]
    public async Task Opted_in_the_pipeline_waits_out_a_short_limit_and_tries_once_more()
    {
        var fake = ProxyLimitingOnce(Limited("BUDGET.RATE", 1));
        using var gw = Limiting(fake, TimeSpan.FromSeconds(5));
        var result = (JsonElement)(await CallThroughChat(gw, PayVia(gw), new() { ["invoiceId"] = "INV-42" }, "call_lim_2"))!;
        Assert.Equal("PAY-2", result.GetProperty("paymentId").GetString());
        Assert.Equal(2, fake.Requests.Count(r => r.Request.RequestUri!.AbsolutePath.StartsWith("/tools/")));
    }

    [Theory]
    [InlineData("LOOP.REPEATED", 30)]   // a loop is never retried
    [InlineData("BUDGET.RATE", 60)]     // longer than the agent is willing to wait
    [InlineData("BUDGET.COST", null)]   // waiting won't help
    public async Task Loops_long_waits_and_spent_budgets_are_not_retried(string code, int? retryAfter)
    {
        var fake = ProxyLimitingOnce(Limited(code, retryAfter));
        using var gw = Limiting(fake, TimeSpan.FromSeconds(45));
        var result = await CallThroughChat(gw, PayVia(gw), new() { ["invoiceId"] = "INV-42" }, "call_lim_3");
        Assert.True(GatewayToolOutcome.TryRead(result, out var o));
        Assert.Equal(GatewayToolOutcome.LimitExceeded, o.Status);
        Assert.Single(fake.Requests, r => r.Request.RequestUri!.AbsolutePath.StartsWith("/tools/"));
        if (code.StartsWith("LOOP")) Assert.Contains("looks like a loop", o.Guidance);
    }

    // ---- Step-up (P2.3) ------------------------------------------------------------------------------

    private const string Weak = """{"error":"insufficient_user_authentication","message":"payments.pay needs a mfa sign-in within 10 minutes.","decisionId":"dec_3","decision":"RequireStepUp","reasons":[{"code":"STEPUP.REQUIRED","message":"x"}],"acr_values":"mfa","max_age":600}""";

    /// <summary>The proxy asks for step-up until the call comes with a gateway token exchanged from the user's new sign-in.</summary>
    private static FakeGateway ProxyWantingStepUp(string strongToken) => new()
    {
        Tool = r => r.Headers.Authorization?.Parameter == strongToken
            ? FakeGateway.Json("""{"paymentId":"PAY-3"}""")
            : FakeGateway.Json(Weak, HttpStatusCode.Unauthorized)
    };

    [Fact]
    public async Task Without_a_step_up_handler_the_model_hears_which_sign_in_is_needed()
    {
        Assert.True(GatewayRefusal.TryParse(Weak, out var r));
        Assert.Equal(new StepUpChallenge("mfa", 600), r.StepUp);

        var fake = ProxyWantingStepUp("tok-2");
        using var gw = Client(fake, new DelegateSubjectTokenSource(_ => ValueTask.FromResult("user-pwd")));
        var result = await CallThroughChat(gw, PayVia(gw), new() { ["invoiceId"] = "INV-42" }, "call_su_1");
        Assert.True(GatewayToolOutcome.TryRead(result, out var o));
        Assert.Equal((GatewayToolOutcome.StepUpRequired, "mfa", 600), (o.Status, o.AcrValues, o.MaxAge));
        Assert.Contains("sign in again with mfa (within 10 minutes)", o.Guidance);
    }

    [Fact]
    public async Task With_a_step_up_handler_the_user_signs_in_again_and_the_same_call_runs_once_more()
    {
        var fake = ProxyWantingStepUp("tok-2");
        var userToken = "user-pwd";
        StepUpChallenge? asked = null;
        var options = Options();
        options.StepUp = (challenge, _) => { asked = challenge; userToken = "user-mfa"; return Task.FromResult(true); };
        using var gw = new GatewayAgentClient(options, new DelegateSubjectTokenSource(_ => ValueTask.FromResult(userToken)), fake);

        var result = (JsonElement)(await CallThroughChat(gw, PayVia(gw), new() { ["invoiceId"] = "INV-42" }, "call_su_2"))!;

        Assert.Equal("PAY-3", result.GetProperty("paymentId").GetString());
        Assert.Equal(new StepUpChallenge("mfa", 600), asked);
        var exchanges = fake.FormsTo("/connect/token").ToList();
        Assert.Equal(2, exchanges.Count); // a new gateway token, from the new user token
        Assert.Contains("subject_token=user-mfa", exchanges[1]);
        var calls = fake.Requests.Where(c => c.Request.RequestUri!.AbsolutePath.StartsWith("/tools/")).Select(c => c.Request).ToList();
        Assert.Equal(2, calls.Count);
        Assert.All(calls, c => Assert.Equal("call_su_2", c.Headers.GetValues("Idempotency-Key").Single()));
    }

    [Fact]
    public async Task If_the_user_does_not_step_up_the_call_is_not_retried()
    {
        var fake = ProxyWantingStepUp("tok-2");
        var options = Options();
        options.StepUp = (_, _) => Task.FromResult(false);
        using var gw = new GatewayAgentClient(options, new DelegateSubjectTokenSource(_ => ValueTask.FromResult("user-pwd")), fake);
        var result = await CallThroughChat(gw, PayVia(gw), new() { ["invoiceId"] = "INV-42" }, "call_su_3");
        Assert.True(GatewayToolOutcome.TryRead(result, out var o));
        Assert.Equal(GatewayToolOutcome.StepUpRequired, o.Status);
        Assert.Single(fake.Requests, c => c.Request.RequestUri!.AbsolutePath.StartsWith("/tools/"));
    }

    // ---- Confirmation on the user's device (CIBA, P2.3) ---------------------------------------------

    private const string SentToDevice = """{"error":"insufficient_user_authentication","message":"Confirmation apr_7 was sent to the user's device.","decisionId":"dec_4","decision":"RequireStepUp","reasons":[{"code":"STEPUP.CONFIRMATION_REQUESTED","message":"x"}],"approvalId":"apr_7","acr_values":"mfa","max_age":600}""";

    /// <summary>
    /// The proxy wants step-up; asked for a device confirmation it sends one (apr_7); with the confirmation grant it runs.
    /// </summary>
    private static FakeGateway ProxyConfirmingOnDevice() => new()
    {
        Tool = r => r.Headers.TryGetValues(GatewayCall.ApprovalHeader, out var g) && g.Single() == "confirm-jws"
            ? FakeGateway.Json("""{"paymentId":"PAY-4"}""")
            : r.Headers.TryGetValues(GatewayCall.ConfirmHeader, out var c) && c.Single() == "device"
                ? FakeGateway.Json(SentToDevice, HttpStatusCode.Unauthorized)
                : FakeGateway.Json(Weak, HttpStatusCode.Unauthorized)
    };

    private static GatewayAgentClient Confirming(FakeGateway fake, TimeSpan? wait) => new(new GatewayAgentOptions
    {
        StsTokenUrl = "http://sts/connect/token", ClientId = "invoice-assistant", ClientSecret = "test-secret",
        PdpUrl = "http://pdp", ProxyUrl = "http://proxy", ConfirmOnDevice = wait,
        ApprovalPollMin = TimeSpan.FromMilliseconds(1), ApprovalPollMax = TimeSpan.FromMilliseconds(5)
    }, new DelegateSubjectTokenSource(_ => ValueTask.FromResult("user-pwd")), fake);

    [Fact]
    public async Task Opted_in_the_sdk_asks_the_users_device_waits_and_runs_the_same_call_once_with_the_confirmation()
    {
        var fake = ProxyConfirmingOnDevice();
        fake.ApprovalStatuses.Enqueue(Status("Pending"));
        fake.ApprovalStatuses.Enqueue(Status("Approved", grant: "confirm-jws", by: "user:alice"));
        using var gw = Confirming(fake, TimeSpan.FromSeconds(5));

        var result = (JsonElement)(await CallThroughChat(gw, PayVia(gw), new() { ["invoiceId"] = "INV-42" }, "call_cf_1"))!;

        Assert.Equal("PAY-4", result.GetProperty("paymentId").GetString());
        var calls = fake.Requests.Where(r => r.Request.RequestUri!.AbsolutePath.StartsWith("/tools/")).Select(r => r.Request).ToList();
        Assert.Equal(3, calls.Count); // refused, sent to the device, run with the grant
        Assert.False(calls[0].Headers.Contains(GatewayCall.ConfirmHeader));
        Assert.Equal("device", calls[1].Headers.GetValues(GatewayCall.ConfirmHeader).Single());
        Assert.False(calls[2].Headers.Contains(GatewayCall.ConfirmHeader));
        Assert.All(calls, c => Assert.Equal("call_cf_1", c.Headers.GetValues("Idempotency-Key").Single()));
        Assert.False(GatewayCall.ConfirmOnDevice);
    }

    [Fact]
    public async Task Declined_on_the_device_the_model_is_told_and_the_call_never_runs()
    {
        var fake = ProxyConfirmingOnDevice();
        fake.ApprovalStatuses.Enqueue(Status("Rejected", by: "user:alice", note: "declined on the user's device"));
        using var gw = Confirming(fake, TimeSpan.FromSeconds(5));
        var result = await CallThroughChat(gw, PayVia(gw), new() { ["invoiceId"] = "INV-42" }, "call_cf_2");
        Assert.True(GatewayToolOutcome.TryRead(result, out var o));
        Assert.Equal((GatewayToolOutcome.StepUpDeclined, "apr_7"), (o.Status, o.ApprovalId));
        Assert.Contains("declined", o.Message);
        Assert.Equal(2, fake.Requests.Count(r => r.Request.RequestUri!.AbsolutePath.StartsWith("/tools/")));
    }

    [Fact]
    public async Task Without_an_answer_in_time_the_model_hears_the_confirmation_is_waiting_on_the_device()
    {
        var fake = ProxyConfirmingOnDevice();
        fake.ApprovalStatuses.Enqueue(Status("Pending"));
        using var gw = Confirming(fake, TimeSpan.FromMilliseconds(50));
        var result = await CallThroughChat(gw, PayVia(gw), new() { ["invoiceId"] = "INV-42" }, "call_cf_3");
        Assert.True(GatewayToolOutcome.TryRead(result, out var o));
        Assert.Equal((GatewayToolOutcome.StepUpRequired, "apr_7"), (o.Status, o.ApprovalId));
        Assert.Contains("sent to the user's device", o.Guidance);
    }
}
