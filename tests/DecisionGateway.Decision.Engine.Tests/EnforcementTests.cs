using Microsoft.Extensions.Configuration;
using System.Security.Claims;
using System.Text;
using DecisionGateway.Abstractions;
using DecisionGateway.Enforcement.Core;
using DecisionGateway.Proxy;
using DecisionGateway.Sdk.AspNetCore;
using Microsoft.AspNetCore.Http;

namespace DecisionGateway.Decision.Engine.Tests;

public sealed class EnforcementTests
{
    private static DecisionResponse Decision(DecisionOutcome outcome, params Obligation[] obligations) => new()
    {
        DecisionId = "dec_1", Decision = outcome, Obligations = obligations,
        Reasons = [new Reason("X", "because")]
    };

    [Theory]
    [InlineData(DecisionOutcome.Deny, 403, "access_denied")]
    [InlineData(DecisionOutcome.RequireApproval, 202, "approval_required")]
    [InlineData(DecisionOutcome.RequireStepUp, 401, "insufficient_user_authentication")]
    public void Non_permits_are_never_forwarded(DecisionOutcome outcome, int status, string error)
    {
        var r = Outcomes.ForNonPermit(Decision(outcome))!;
        Assert.False(r.Forward);
        Assert.Equal(status, r.StatusCode);
        Assert.Contains(error, System.Text.Json.JsonSerializer.Serialize(r.Body));
    }

    [Fact]
    public void Permits_pass_through_the_outcome_mapping()
    {
        Assert.Null(Outcomes.ForNonPermit(Decision(DecisionOutcome.Permit)));
        Assert.Null(Outcomes.ForNonPermit(Decision(DecisionOutcome.PermitWithObligations)));
    }

    [Fact]
    public void Obligations_become_a_plan_and_unknown_ones_fail_closed()
    {
        var headers = new HeaderDictionary { ["Idempotency-Key"] = "ticket-123" };
        var (plan, failure) = Obligations.Plan(Decision(DecisionOutcome.PermitWithObligations,
            new("audit.level", "full"), new("downstream.token.ttl", "30"), new("idempotency", "required")), headers);
        Assert.Null(failure);
        Assert.Equal(new EnforcementPlan(30, "ticket-123", true), plan);

        var (_, missingKey) = Obligations.Plan(Decision(DecisionOutcome.PermitWithObligations, new Obligation("idempotency", "required")), new HeaderDictionary());
        Assert.Equal(428, missingKey!.StatusCode);

        var (_, unknown) = Obligations.Plan(Decision(DecisionOutcome.PermitWithObligations, new Obligation("redact.pii", "ssn")), headers);
        Assert.Equal(403, unknown!.StatusCode);
    }

    private static DefaultHttpContext Request(string method, string? body, params (string Key, string Value)[] route)
    {
        var http = new DefaultHttpContext();
        http.Request.Method = method;
        foreach (var (k, v) in route) http.Request.RouteValues[k] = v;
        if (body is not null)
        {
            var bytes = Encoding.UTF8.GetBytes(body);
            http.Request.Body = new MemoryStream(bytes);
            http.Request.ContentLength = bytes.Length;
            http.Request.ContentType = "application/json";
        }
        return http;
    }

    [Fact]
    public async Task Arguments_come_from_route_and_body_and_the_body_stays_readable()
    {
        var http = Request("POST", """{"title":"VPN down","priority":2}""", ("queue", "support"));
        var (args, failure) = await Arguments.ExtractAsync(http.Request, ["queue"], 1024, TestContext.Current.CancellationToken);

        Assert.Null(failure);
        Assert.Equal("support", args!["queue"].GetString());
        Assert.Equal("VPN down", args["title"].GetString());
        Assert.Equal(2, args["priority"].GetInt32());
        Assert.Equal(0, http.Request.Body.Position); // rewound for forwarding
    }

    [Theory]
    [InlineData("""{"queue":"finance","title":"x"}""", 400)] // body tries to override the path
    [InlineData("""["not","an","object"]""", 400)]
    [InlineData("""{"title":""", 400)]
    public async Task Ambiguous_or_invalid_bodies_are_refused(string body, int status)
    {
        var http = Request("POST", body, ("queue", "support"));
        var (_, failure) = await Arguments.ExtractAsync(http.Request, ["queue"], 1024, TestContext.Current.CancellationToken);
        Assert.Equal(status, failure!.StatusCode);
    }

    [Fact]
    public async Task Oversized_bodies_are_refused_before_reading()
    {
        var http = Request("POST", new string('x', 100), ("queue", "support"));
        var (_, failure) = await Arguments.ExtractAsync(http.Request, ["queue"], 10, TestContext.Current.CancellationToken);
        Assert.Equal(413, failure!.StatusCode);
    }

    [Fact]
    public void Proxy_routes_come_from_approved_tools_with_http_bindings()
    {
        var tools = DecisionGateway.Enforcement.Core.ToolManifest.Load(Path.Combine(AppContext.BaseDirectory, "policies", "manifests", "tools.json"));
        var routes = ToolRoutes.Routes(tools);

        Assert.Equal(["invoices.get", "mail.read", "tickets.create", "tickets.get"], routes.Select(r => r.RouteId).Order());
        var tickets = routes.Single(r => r.RouteId == "tickets.create");
        Assert.Equal("/tools/queues/{queue}/tickets", tickets.Match.Path);
        Assert.Equal(["POST"], tickets.Match.Methods);
        Assert.Equal(["queue"], ToolRoutes.RouteParameters("/queues/{queue}/tickets"));

        var suspended = tools.Select(t => t with { Status = LifecycleStatus.Suspended });
        Assert.Empty(ToolRoutes.Routes(suspended));

        // A tool whose upstream this proxy does not know gets no route (instead of breaking the whole config).
        var clusters = new Microsoft.Extensions.Configuration.ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["invoices-api"] = "http://invoices" }).Build();
        var (built, configs, skipped) = ToolRoutes.Build(tools, clusters);
        Assert.Equal(["invoices.get", "mail.read"], built.Select(r => r.RouteId).Order());
        Assert.Equal(["invoices-api"], configs.Select(c => c.ClusterId));
        Assert.Equal(["tickets.create (cluster tickets-api)", "tickets.get (cluster tickets-api)"], skipped.Order());
    }

    [Fact]
    public void Tool_sdk_reads_the_caller_from_a_tool_token()
    {
        var user = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim("sub", "user:alice"),
            new Claim("decision_id", "dec_9"),
            new Claim("scope", "invoices.read tickets.write"),
            new Claim("act", """{"sub":"agent:support-copilot","act":{"sub":"agent:invoice-assistant"}}""")
        ], "test"));

        var caller = ToolCaller.From(user)!;
        Assert.Equal("user:alice", caller.Subject);
        Assert.Equal(["agent:support-copilot", "agent:invoice-assistant"], caller.Actors);
        Assert.True(caller.HasScope("tickets.write"));
        Assert.Null(ToolCaller.From(new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "user:alice")], "test"))));
    }
}
