using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using DecisionGateway.Samples.A2aAgents;
using DecisionGateway.Sdk;
using DecisionGateway.Sdk.AspNetCore;

// One image, three sample A2A agents: Sample:Agent = analytics | invoice-assistant | support-copilot. They are scripted,
// not models: asked to read an invoice, they read it through the gateway and answer with what they got, or the refusal.
var builder = WebApplication.CreateBuilder(args);
builder.AddServiceDefaults();
// Only tokens the STS made for this agent (audience a2a:<agent>), after the gateway allowed the delegation. An agent that
// comes straight here, past the A2A proxy, has none.
builder.Services.AddGatewayToolAuthentication(builder.Configuration);

var agent = builder.Configuration["Sample:Agent"] ?? "analytics";
var url = builder.Configuration["Sample:Url"] ?? "http://localhost:8080/a2a";
var settings = builder.Configuration.GetSection(GatewayAgentOptions.Section).Get<GatewayAgentOptions>() ?? new GatewayAgentOptions();
settings.ClientId = agent;
var card = Cards.For(agent, url).ToJsonString();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapDefaultEndpoints();
app.MapGet("/.well-known/agent-card.json", () => Results.Text(card, "application/json"));

app.MapPost("/a2a", async (HttpContext http, JsonObject rpc, CancellationToken ct) =>
{
    var id = rpc["id"]?.DeepClone();
    var method = rpc["method"]?.ToString();
    if (method is not ("message/send" or "message/stream")) return Results.Json(Reply(id, "error", Error(-32601, "Method not found.")));

    var text = string.Join(' ', ((rpc["params"]?["message"]?["parts"] as JsonArray) ?? []).OfType<JsonObject>().Select(p => p["text"]?.ToString()));
    // The token is exchanged once, for a gateway token of this agent's own in the caller's chain, with a key made for it.
    var token = http.Request.Headers.Authorization.ToString()["Bearer ".Length..];
    var run = http.Request.Headers[GatewayCall.RunHeader].FirstOrDefault();

    if (method == "message/send") return Results.Json(await AnswerAsync(id, text, token, run, ct));

    http.Response.ContentType = "text/event-stream";
    await SendEventAsync(Reply(id, "result", new JsonObject
    {
        ["kind"] = "status-update", ["taskId"] = http.Caller().DecisionId, ["contextId"] = http.Caller().DecisionId,
        ["status"] = new JsonObject { ["state"] = "working" }, ["final"] = false
    }));
    await SendEventAsync(await AnswerAsync(id, text, token, run, ct));
    return Results.Empty;

    async Task SendEventAsync(JsonObject e)
    {
        await http.Response.WriteAsync($"data: {e.ToJsonString()}\n\n", ct);
        await http.Response.Body.FlushAsync(ct);
    }
}).RequireGatewayTool();
app.Run();

async Task<JsonObject> AnswerAsync(JsonNode? id, string text, string token, string? run, CancellationToken ct)
{
    var invoice = Patterns.Invoice().Match(text);
    if (!invoice.Success) return Reply(id, "result", Message("Name one invoice, such as INV-42."));
    using var gateway = new GatewayAgentClient(settings, new DelegateSubjectTokenSource(_ => ValueTask.FromResult(token)));
    // The caller's run goes on, so its limits and what it has read count here too.
    using var _ = GatewayCall.BeginRun(run);
    try
    {
        using var resp = await gateway.Http.GetAsync($"tools/invoices/{invoice.Value}", ct);
        return Reply(id, "result", Message($"{invoice.Value}: {await resp.ReadToolResultAsync(ct)}"));
    }
    catch (GatewayRefusalException ex)
    {
        return Reply(id, "result", Message($"Refused {(ex.Refusal.Reasons is [var first, ..] ? first.Code : ex.Refusal.Error)}: {ex.Message}"));
    }
    catch (Exception ex) when (ex is DecisionGatewayException or HttpRequestException)
    {
        app.Logger.LogWarning(ex, "{Agent} could not do what it was asked", agent);
        return Reply(id, "error", Error(-32603, "The agent could not reach the gateway or the tool."));
    }
}

static JsonObject Message(string text) => new()
{
    ["kind"] = "message", ["role"] = "agent", ["messageId"] = Guid.NewGuid().ToString("N"),
    ["parts"] = new JsonArray(new JsonObject { ["kind"] = "text", ["text"] = text })
};

static JsonObject Error(int code, string message) => new() { ["code"] = code, ["message"] = message };

static JsonObject Reply(JsonNode? id, string member, JsonObject value) =>
    new() { ["jsonrpc"] = "2.0", ["id"] = id?.DeepClone(), [member] = value };

internal static partial class Patterns
{
    [GeneratedRegex(@"\bINV-[A-Za-z0-9]{1,20}\b")]
    public static partial Regex Invoice();
}
