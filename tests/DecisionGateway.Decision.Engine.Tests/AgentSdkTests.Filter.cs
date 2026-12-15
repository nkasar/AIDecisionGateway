using System.Net;
using System.Text.Json;
using DecisionGateway.Sdk;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>The SDK's RAG filter helper (P3.8): <c>gateway.Decisions.FilterAsync</c>.</summary>
public sealed partial class AgentSdkTests
{
    /// <summary>A decision service that keeps every object except those listed, as /v1/filter would.</summary>
    private static Func<HttpRequestMessage, HttpResponseMessage> FilterKeepingAllBut(params string[] denied) => request =>
    {
        if (request.RequestUri!.AbsolutePath != "/v1/filter") return new HttpResponseMessage(HttpStatusCode.NotFound);
        using var body = JsonDocument.Parse(request.Content!.ReadAsStringAsync().GetAwaiter().GetResult());
        var objects = body.RootElement.GetProperty("objects").EnumerateArray().Select(o => o.GetString()!).ToList();
        var kept = objects.Where(o => !denied.Contains(o)).ToList();
        return FakeGateway.Json(JsonSerializer.Serialize(new
        {
            decisionId = $"flt_{objects.Count}",
            decision = "Permit",
            allowed = kept,
            removed = objects.Count - kept.Count,
            reasons = new[] { new { code = "FILTER.APPLIED", message = "x" } }
        }));
    };

    [Fact]
    public async Task Filter_keeps_the_items_the_gateway_allows_in_order()
    {
        var fake = new FakeGateway { Tool = FilterKeepingAllBut("kb_article:KB-310") };
        using var gw = Client(fake);
        var hits = new[] { ("KB-310", 0.9), ("KB-101", 0.8), ("KB-204", 0.5) };

        var visible = await gw.Decisions.FilterAsync(hits, h => $"kb_article:{h.Item1}", "can_read", "kb.search", Ct);

        Assert.Equal(["KB-101", "KB-204"], visible.Select(h => h.Item1));
        var sent = JsonDocument.Parse(fake.FormsTo("/v1/filter").Single()).RootElement;
        Assert.Equal("can_read", sent.GetProperty("relation").GetString());
        Assert.Equal("kb.search", sent.GetProperty("tool").GetString());
        // The agent's own gateway token.
        Assert.Equal("Bearer", fake.Requests.Single(r => r.Request.RequestUri!.AbsolutePath == "/v1/filter").Request.Headers.Authorization!.Scheme);
    }

    [Fact]
    public async Task Filter_splits_more_than_500_objects_into_audited_calls()
    {
        var fake = new FakeGateway { Tool = FilterKeepingAllBut("doc:7") };
        using var gw = Client(fake);
        var ids = Enumerable.Range(1, 1201).Select(i => $"doc:{i}").ToList();

        var result = await gw.Decisions.FilterAsync(ids, "can_read", ct: Ct);

        Assert.Equal(["flt_500", "flt_500", "flt_201"], result.DecisionIds);
        Assert.Equal(1200, result.Allowed.Count);
        Assert.Equal(1, result.Removed);
        Assert.Equal(ids.Where(i => i != "doc:7"), result.Allowed);
    }

    [Fact]
    public async Task Filter_errors_throw_so_nothing_is_kept()
    {
        var fake = new FakeGateway { Tool = _ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable) };
        using var gw = Client(fake);
        var e = await Assert.ThrowsAsync<DecisionGatewayException>(() => gw.Decisions.FilterAsync(["doc:1"], "can_read", ct: Ct));
        Assert.Equal(503, e.StatusCode);
    }

    [Fact]
    public async Task Filter_of_nothing_asks_nothing()
    {
        var fake = new FakeGateway();
        using var gw = Client(fake);
        Assert.Empty((await gw.Decisions.FilterAsync([], "can_read", ct: Ct)).Allowed);
        Assert.Empty(fake.FormsTo("/v1/filter"));
    }
}
