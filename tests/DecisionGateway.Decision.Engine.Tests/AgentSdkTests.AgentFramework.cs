using System.Net;
using System.Text.Json;
using DecisionGateway.Sdk;
using DecisionGateway.Sdk.AgentFramework;
using DecisionGateway.Sdk.ExtensionsAI;
using Microsoft.Agents.AI;
using Microsoft.Extensions.AI;
using FunctionCallContent = Microsoft.Extensions.AI.FunctionCallContent;
using FunctionResultContent = Microsoft.Extensions.AI.FunctionResultContent;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>The Microsoft Agent Framework integration: a real <see cref="ChatClientAgent"/> over a scripted model.</summary>
public sealed partial class AgentSdkTests
{
    /// <summary>
    /// Calls the tool once; afterwards answers with the status of the newest tool result it has seen, so a test can
    /// read what the model was told.
    /// </summary>
    private sealed class ScriptedAgentModel(string tool, Dictionary<string, object?> args, string callId) : IChatClient
    {
        public List<List<ChatMessage>> Seen { get; } = [];

        public Task<ChatResponse> GetResponseAsync(IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken ct = default)
        {
            var history = messages.ToList();
            Seen.Add(history);
            var last = history.SelectMany(m => m.Contents).OfType<FunctionResultContent>().LastOrDefault();
            if (last is null)
                return Task.FromResult(new ChatResponse(new ChatMessage(ChatRole.Assistant, [new FunctionCallContent(callId, tool, args)])));
            var said = GatewayToolOutcome.TryRead(last.Result, out var o) ? o.Status : "ok:" + JsonSerializer.Serialize(last.Result);
            return Task.FromResult(new ChatResponse(new ChatMessage(ChatRole.Assistant, $"{last.CallId} {said}")));
        }

        public IAsyncEnumerable<ChatResponseUpdate> GetStreamingResponseAsync(IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken ct = default) =>
            GetResponseAsync(messages, options, ct).Result.ToChatResponseUpdates().ToAsyncEnumerable();
        public object? GetService(Type serviceType, object? serviceKey = null) => null;
        public void Dispose() { }
    }

    private static AIAgent Agent(GatewayAgentClient gw, IChatClient model, AIFunction tool, bool passTools = false) =>
        new ChatClientAgent(model, instructions: "Pay invoices.", name: "invoice-assistant", tools: [tool])
            .AsBuilder()
            .UseDecisionGateway(gw, passTools ? [tool] : null)
            .Build();

    private static IEnumerable<HttpRequestMessage> ToolCalls(FakeGateway fake) =>
        fake.Requests.Where(r => r.Request.RequestUri!.AbsolutePath.StartsWith("/tools/")).Select(r => r.Request);

    [Fact]
    public async Task Agent_framework_decides_in_process_tools_before_they_run()
    {
        var fake = new FakeGateway { Decision = """{"decisionId":"dec_3","decision":"Deny","reasons":[{"code":"FGA.RELATIONSHIP_MISSING","message":"no"}]}""" };
        using var gw = Client(fake);
        var ran = false;
        var search = AIFunctionFactory.Create((string query) => { ran = true; return "found"; }, "kb.search").EnforcedInProcess("kb.search");
        var model = new ScriptedAgentModel("kb.search", new() { ["query"] = "vpn" }, "call_kb_2");

        var response = await Agent(gw, model, search).RunAsync("find the vpn guide", cancellationToken: Ct);

        Assert.False(ran);
        Assert.Equal("call_kb_2 denied", response.Text);
        Assert.Contains("\"tool\":\"kb.search\"", fake.FormsTo("/v1/decisions").Single());
        Assert.Empty(response.GetGatewayApprovalRequests());
    }

    [Fact]
    public async Task Agent_framework_pauses_a_held_call_and_reports_it_as_an_approval_request()
    {
        var fake = ProxyHoldingUntilGrant();
        using var gw = Waiting(fake, wait: null);
        var model = new ScriptedAgentModel("payments.pay", new() { ["invoiceId"] = "INV-42" }, "call_pay_20");
        var agent = Agent(gw, model, PayVia(gw));

        var response = await agent.RunAsync("pay INV-42", await agent.CreateSessionAsync(Ct), cancellationToken: Ct);

        Assert.Equal("call_pay_20 pending_approval", response.Text);
        var held = Assert.Single(response.GetGatewayApprovalRequests());
        Assert.Equal(("apr_7", "payments.pay", "payments.pay", "call_pay_20"), (held.ApprovalId, held.ToolId, held.FunctionName, held.CallId));
        Assert.Equal("INV-42", held.Arguments["invoiceId"].GetString());
        Assert.Equal("call_pay_20", Assert.Single(ToolCalls(fake)).Headers.GetValues("Idempotency-Key").Single());
        Assert.DoesNotContain(fake.Requests, r => r.Request.RequestUri!.AbsolutePath.StartsWith("/v1/approvals"));
    }

    [Fact]
    public async Task Agent_framework_resumes_an_approved_call_once_with_the_grant_after_the_session_was_saved()
    {
        var fake = ProxyHoldingUntilGrant();
        using var gw = Waiting(fake, wait: null);
        var model = new ScriptedAgentModel("payments.pay", new() { ["invoiceId"] = "INV-42" }, "call_pay_21");
        var agent = Agent(gw, model, PayVia(gw));
        var session = await agent.CreateSessionAsync(Ct);
        var held = Assert.Single((await agent.RunAsync("pay INV-42", session, cancellationToken: Ct)).GetGatewayApprovalRequests());

        // The host keeps the session and the request while a person decides (e.g. across a restart)...
        var savedSession = await agent.SerializeSessionAsync(session, cancellationToken: Ct);
        var savedRequest = JsonSerializer.Serialize(held);
        fake.ApprovalStatuses.Enqueue(Status("Approved", grant: "grant-jws", by: "user:bob"));

        // ...and resumes once it is decided.
        var restored = await agent.DeserializeSessionAsync(savedSession, cancellationToken: Ct);
        var request = JsonSerializer.Deserialize<GatewayApprovalRequest>(savedRequest)!;
        var response = await agent.RunAsync(request.CreateResumeMessage(), restored, cancellationToken: Ct);

        Assert.Equal("call_pay_21.approved ok:{\"paymentId\":\"PAY-1\",\"grant\":\"grant-jws\"}", response.Text);
        var calls = ToolCalls(fake).ToList();
        Assert.Equal(2, calls.Count);
        Assert.Equal("grant-jws", calls[1].Headers.GetValues(GatewayCall.ApprovalHeader).Single());
        Assert.All(calls, c => Assert.Equal("call_pay_21", c.Headers.GetValues("Idempotency-Key").Single())); // the same call
        Assert.Null(GatewayCall.ApprovalGrant);

        // The model saw the original pending result, then the resumed call and its result; never the resume content.
        var seen = model.Seen.Last();
        Assert.DoesNotContain(seen.SelectMany(m => m.Contents), c => c is GatewayApprovalResumeContent);
        Assert.Contains(seen.SelectMany(m => m.Contents).OfType<FunctionCallContent>(), c => c.CallId == "call_pay_21" + DecisionGatewayAgentExtensions.ResumedCallSuffix);
        Assert.Empty(seen.GetGatewayApprovalRequests()); // resumed, so no longer outstanding
    }

    [Fact]
    public async Task Agent_framework_reports_a_rejection_on_resume_and_never_runs_the_call()
    {
        var fake = ProxyHoldingUntilGrant();
        using var gw = Waiting(fake, wait: null);
        var model = new ScriptedAgentModel("payments.pay", new() { ["invoiceId"] = "INV-42" }, "call_pay_22");
        var agent = Agent(gw, model, PayVia(gw));
        var session = await agent.CreateSessionAsync(Ct);
        var held = Assert.Single((await agent.RunAsync("pay INV-42", session, cancellationToken: Ct)).GetGatewayApprovalRequests());
        fake.ApprovalStatuses.Enqueue(Status("Rejected", by: "user:bob", note: "wrong invoice"));

        var response = await agent.RunAsync(held.CreateResumeMessage(), session, cancellationToken: Ct);

        Assert.Equal("call_pay_22.approved approval_rejected", response.Text);
        Assert.Single(ToolCalls(fake)); // only the first, held, attempt
        var told = model.Seen.Last().SelectMany(m => m.Contents).OfType<FunctionResultContent>().Last();
        Assert.True(GatewayToolOutcome.TryRead(told.Result, out var o));
        Assert.Contains("wrong invoice", o.Message);
    }

    [Fact]
    public async Task Agent_framework_refuses_to_resume_a_call_that_is_still_pending()
    {
        var fake = ProxyHoldingUntilGrant();
        using var gw = Waiting(fake, wait: null);
        var model = new ScriptedAgentModel("payments.pay", new() { ["invoiceId"] = "INV-42" }, "call_pay_23");
        var agent = Agent(gw, model, PayVia(gw));
        var session = await agent.CreateSessionAsync(Ct);
        var held = Assert.Single((await agent.RunAsync("pay INV-42", session, cancellationToken: Ct)).GetGatewayApprovalRequests());
        fake.ApprovalStatuses.Enqueue(Status("Pending"));
        var turns = model.Seen.Count;

        var ex = await Assert.ThrowsAsync<GatewayApprovalPendingException>(() => agent.RunAsync(held.CreateResumeMessage(), session, cancellationToken: Ct));

        Assert.Equal("apr_7", ex.Request.ApprovalId);
        Assert.Equal(turns, model.Seen.Count); // the model was not asked
        Assert.Single(ToolCalls(fake));
    }

    [Fact]
    public async Task Agent_framework_resume_with_changed_arguments_is_refused_by_the_gateway()
    {
        // A changed request naming different arguments: the gateway's grant is bound to the approved arguments, so
        // the gateway refuses it (as the decision engine does, APPROVAL.GRANT_MISMATCH) instead of running it.
        var fake = new FakeGateway
        {
            Tool = r => !r.Headers.Contains(GatewayCall.ApprovalHeader) ? FakeGateway.Json(Held, HttpStatusCode.Accepted)
                : r.RequestUri!.AbsolutePath.EndsWith("/INV-42") ? FakeGateway.Json("""{"paymentId":"PAY-1"}""")
                : FakeGateway.Json("""{"error":"access_denied","message":"The arguments differ from the ones that were approved.","decisionId":"dec_10","decision":"Deny","reasons":[{"code":"APPROVAL.GRANT_MISMATCH","message":"The arguments differ from the ones that were approved."}]}""", HttpStatusCode.Forbidden)
        };
        fake.ApprovalStatuses.Enqueue(Status("Approved", grant: "grant-jws", by: "user:bob"));
        using var gw = Waiting(fake, wait: null);
        var model = new ScriptedAgentModel("payments.pay", new() { ["invoiceId"] = "INV-42" }, "call_pay_24");
        var agent = Agent(gw, model, PayVia(gw), passTools: true);
        var session = await agent.CreateSessionAsync(Ct);
        var held = Assert.Single((await agent.RunAsync("pay INV-42", session, cancellationToken: Ct)).GetGatewayApprovalRequests());
        var forged = held with { Arguments = new Dictionary<string, JsonElement> { ["invoiceId"] = JsonSerializer.SerializeToElement("INV-99") } };

        var response = await agent.RunAsync(forged.CreateResumeMessage(), session, cancellationToken: Ct);

        Assert.Equal("call_pay_24.approved denied", response.Text);
        Assert.EndsWith("/INV-99", ToolCalls(fake).Last().RequestUri!.AbsolutePath);
    }

    [Fact]
    public async Task Agent_framework_streaming_runs_resolve_resumes_too()
    {
        var fake = ProxyHoldingUntilGrant();
        using var gw = Waiting(fake, wait: null);
        var model = new ScriptedAgentModel("payments.pay", new() { ["invoiceId"] = "INV-42" }, "call_pay_25");
        var agent = Agent(gw, model, PayVia(gw));
        var session = await agent.CreateSessionAsync(Ct);
        var held = Assert.Single((await agent.RunAsync("pay INV-42", session, cancellationToken: Ct)).GetGatewayApprovalRequests());
        fake.ApprovalStatuses.Enqueue(Status("Approved", grant: "grant-jws", by: "user:bob"));

        var text = "";
        await foreach (var update in agent.RunStreamingAsync(held.CreateResumeMessage(), session, cancellationToken: Ct))
            text += update.Text;

        Assert.StartsWith("call_pay_25.approved ok:", text);
        Assert.Equal(2, ToolCalls(fake).Count());
    }
}
