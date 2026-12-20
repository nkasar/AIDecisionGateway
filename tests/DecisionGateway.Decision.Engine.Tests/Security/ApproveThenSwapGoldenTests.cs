using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using DecisionGateway.Abstractions;
using DecisionGateway.Enforcement.Core;
using Microsoft.AspNetCore.Http;
using static DecisionGateway.Decision.Engine.Tests.TestHarness;

namespace DecisionGateway.Decision.Engine.Tests.Security;

/// <summary>
/// Approve-then-swap (P3.10): a person approves one call, and the agent tries to run another with it; or the gateway
/// decides on one set of arguments and the tool is given another.
/// </summary>
[Trait("Category", "Security")]
public sealed class ApproveThenSwapGoldenTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const string Approved = """{"invoiceId":"INV-42","amount":2500,"currency":"USD","note":{"po":"7"}}""";

    private static DecisionRequest Pay(string args, string tool = "payments.pay") =>
        new() { Tool = tool, Arguments = Golden.Arguments(JsonNode.Parse(args)!), RunId = "run-1" };

    /// <summary>Parsed as an enforcement point receives it: JsonNode would refuse or drop a repeated name.</summary>
    private static DecisionRequest Raw(string tool, string args) => new()
    {
        Tool = tool, RunId = "run-1",
        Arguments = JsonDocument.Parse(args).RootElement.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.Clone())
    };

    [Theory]
    [InlineData("amount raised", """{"invoiceId":"INV-42","amount":2501,"currency":"USD","note":{"po":"7"}}""")]
    [InlineData("amount raised by a cent", """{"invoiceId":"INV-42","amount":2500.01,"currency":"USD","note":{"po":"7"}}""")]
    [InlineData("another invoice", """{"invoiceId":"INV-43","amount":2500,"currency":"USD","note":{"po":"7"}}""")]
    [InlineData("another currency", """{"invoiceId":"INV-42","amount":2500,"currency":"EUR","note":{"po":"7"}}""")]
    [InlineData("a value deep inside changed", """{"invoiceId":"INV-42","amount":2500,"currency":"USD","note":{"po":"8"}}""")]
    [InlineData("an argument added", """{"invoiceId":"INV-42","amount":2500,"currency":"USD","note":{"po":"7"},"payee":"IBAN-X"}""")]
    [InlineData("an argument left out", """{"invoiceId":"INV-42","amount":2500,"currency":"USD"}""")]
    public async Task A_grant_never_runs_a_changed_call(string what, string swapped)
    {
        using var store = Golden.Shipped();
        var approvals = new FakeApprovals();
        var h = new TestHarness { Policy = store, Approvals = approvals };
        var grant = approvals.Approve(Pay(Approved));

        var r = await h.Engine.DecideAsync(Pay(swapped) with { Approval = grant }, Golden.Alice, Ct);
        Assert.False(Golden.Permitted(r.Decision), $"{what}: permitted");
        Assert.Empty(approvals.Used);

        // The control: the grant is good, and still unspent after the attempt.
        var real = await h.Engine.DecideAsync(Pay(Approved) with { Approval = grant }, Golden.Alice, Ct);
        Assert.True(Golden.Permitted(real.Decision), $"{what}: the approved call itself was {real.Decision}");
        Assert.False(Golden.Permitted((await h.Engine.DecideAsync(Pay(Approved) with { Approval = grant }, Golden.Alice, Ct)).Decision), "the grant ran twice");
    }

    [Fact]
    public async Task A_grant_runs_only_its_own_tool_user_and_agents()
    {
        using var store = Golden.Shipped();
        var approvals = new FakeApprovals();
        var h = new TestHarness { Policy = store, Approvals = approvals };
        var call = Pay(Approved);
        var bob = Delegated("bob", "invoice-assistant", "payments.pay");

        async Task Refused(DecisionRequest request, GatewayPrincipal who, string grant) =>
            Assert.False(Golden.Permitted((await h.Engine.DecideAsync(request with { Approval = grant }, who, Ct)).Decision));

        await Refused(call, bob, approvals.Approve(call));                                              // alice's grant, bob's call
        await Refused(call, Golden.Alice, approvals.Approve(call, agent: "agent:support-copilot"));     // another agent's grant
        await Refused(call, Golden.Alice, approvals.Approve(call with { Tool = "email.send" }));        // another tool's grant
        Assert.Empty(approvals.Used);
    }

    /// <summary>The user's own confirmation stands in for signing in again, never for another person's approval.</summary>
    [Fact]
    public async Task The_users_confirmation_is_not_an_approval()
    {
        using var store = Golden.Shipped();
        var approvals = new FakeApprovals();
        var h = new TestHarness { Policy = store, Approvals = approvals, StepUp = true };
        var r = await h.Engine.DecideAsync(Pay(Approved) with { Approval = approvals.Confirm(Pay(Approved)) }, Golden.Alice, Ct);
        Assert.Equal(DecisionOutcome.RequireApproval, r.Decision);
    }

    /// <summary>
    /// Many tools read argument names ignoring case, and the last one wins: <c>amount</c> is checked, <c>Amount</c> is paid.
    /// </summary>
    [Theory]
    [InlineData("payments.pay", """{"invoiceId":"INV-42","amount":500,"Amount":25000,"currency":"USD"}""")]
    [InlineData("payments.pay", """{"invoiceId":"INV-42","InvoiceID":"INV-99","amount":500,"currency":"USD"}""")]
    [InlineData("payments.pay", """{"invoiceId":"INV-42","amount":500,"currency":"USD","note":{"po":"7","po":"8"}}""")]
    [InlineData("payments.pay", """{"invoiceId":"INV-42","amount":500,"currency":"USD","lines":[{"po":"7","PO":"8"}]}""")]
    [InlineData("invoices.get", """{"invoiceId":"INV-42","InvoiceId":"INV-99"}""")]
    public async Task Arguments_that_two_readers_can_read_differently_are_refused(string tool, string args)
    {
        using var store = Golden.Shipped();
        var h = new TestHarness { Policy = store };
        Assert.True(Golden.Permitted((await h.Engine.DecideAsync(Golden.Ordinary(tool), Golden.Alice, Ct)).Decision));

        var r = await h.Engine.DecideAsync(Raw(tool, args), Golden.Alice, Ct);
        Assert.Equal(DecisionOutcome.Deny, r.Decision);
        Assert.Equal("REQUEST.AMBIGUOUS_ARGUMENT", r.Reasons[0].Code);
    }

    /// <summary>A checked argument under another spelling would skip its rule: no <c>queue</c> to check, <c>Queue</c> used.</summary>
    [Fact]
    public async Task A_checked_argument_cannot_hide_behind_another_spelling()
    {
        var tools = LoadRegistry(tool: t => t.Id == "tickets.create" ? t with { Guardrails = null } : t);
        var r = await new TestHarness { Registry = tools }.Engine.DecideAsync(
            Raw("tickets.create", """{"Queue":"hr","title":"Raise"}"""), Golden.Bob, Ct);
        Assert.Equal(DecisionOutcome.Deny, r.Decision);
        Assert.Equal("REQUEST.AMBIGUOUS_ARGUMENT", r.Reasons[0].Code);
    }

    // ---- The HTTP proxy: what it forwards is what was decided ----

    private static DefaultHttpContext Request(string method, string? body, string query = "")
    {
        var http = new DefaultHttpContext();
        http.Request.Method = method;
        http.Request.QueryString = new QueryString(query);
        http.Request.RouteValues["invoiceId"] = "INV-42";
        if (body is not null)
        {
            var bytes = Encoding.UTF8.GetBytes(body);
            http.Request.Body = new MemoryStream(bytes);
            http.Request.ContentLength = bytes.Length;
            http.Request.ContentType = "application/json";
        }
        return http;
    }

    [Theory]
    [InlineData("GET", null, "?invoiceId=INV-99")]
    [InlineData("GET", null, "?include=bankDetails")]
    [InlineData("POST", """{"amount":500}""", "?amount=25000")]
    [InlineData("GET", """{"invoiceId":"INV-99"}""", "")]
    [InlineData("DELETE", """{"all":true}""", "")]
    [InlineData("POST", """{"amount":500,"amount":25000}""", "")]
    [InlineData("POST", """{"amount":500,"Amount":25000}""", "")]
    [InlineData("POST", """{"InvoiceId":"INV-99","amount":500}""", "")]
    public async Task The_proxy_forwards_nothing_the_decision_did_not_see(string method, string? body, string query)
    {
        var (_, failure) = await Arguments.ExtractAsync(Request(method, body, query).Request, ["invoiceId"], 1024, Ct);
        Assert.NotNull(failure);
        Assert.Equal(400, failure.StatusCode);
    }

    [Theory]
    [InlineData("GET", null)]
    [InlineData("DELETE", null)]
    [InlineData("POST", """{"amount":500,"note":"ok"}""")]
    public async Task Ordinary_requests_still_pass(string method, string? body)
    {
        var (args, failure) = await Arguments.ExtractAsync(Request(method, body).Request, ["invoiceId"], 1024, Ct);
        Assert.Null(failure);
        Assert.Equal("INV-42", args!["invoiceId"].GetString());
    }
}
