using System.Collections.Concurrent;
using System.ComponentModel;
using System.Text.Json;
using DecisionGateway.Samples;
using DecisionGateway.Sdk.AspNetCore;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

// One image, two mock MCP servers: Sample:Server = payments | email.
var builder = WebApplication.CreateBuilder(args);
builder.AddServiceDefaults();
builder.Services.AddGatewayToolAuthentication(builder.Configuration);
builder.Services.AddHttpContextAccessor();

var server = builder.Configuration["Sample:Server"] ?? "payments";
var mcp = builder.Services.AddMcpServer(o => o.ServerInfo = new() { Name = $"{server}-mcp", Version = "1.0.0" })
    .WithHttpTransport(t => t.Stateless = true);
if (server == "payments") mcp.WithTools<PaymentTools>();
else mcp.WithTools<EmailTools>();

var app = builder.Build();
Effects.Configure(app.Configuration["Sample:EffectsDir"], server + "-mcp");
app.UseAuthentication();
app.UseAuthorization();
app.MapDefaultEndpoints();
// Any token for this server's audience may connect (the gateway lists tools with a discovery token);
// every tool call additionally needs a decision (see Gate.Require).
app.MapMcp("/mcp").RequireGatewayToolTransport();
app.Run();

static class Gate
{
    /// <summary>Refuses tool calls whose token carries no decision, user or the scope the tool needs.</summary>
    public static ToolCaller Require(IHttpContextAccessor http, string scope)
    {
        var caller = http.HttpContext.TryCaller()
                     ?? throw new McpException("Tool calls need a gateway tool token bound to a decision.");
        if (!caller.HasScope(scope)) throw new McpException($"The token lacks the {scope} scope.");
        return caller;
    }

    /// <summary>The call's arguments as sent, the way the gateway decided on them (not as the tool bound them).</summary>
    public static Dictionary<string, JsonElement> Arguments(RequestContext<CallToolRequestParams> request) =>
        request.Params?.Arguments is { } a ? a.ToDictionary(p => p.Key, p => p.Value.Clone(), StringComparer.Ordinal) : [];

    public static string IdempotencyKey(IHttpContextAccessor http) =>
        http.HttpContext?.Request.Headers["Idempotency-Key"].ToString() is { Length: > 0 } key
            ? key : throw new McpException("An Idempotency-Key header is required.");
}

[McpServerToolType]
public sealed class PaymentTools
{
    private static readonly ConcurrentDictionary<string, object> Payments = new();

    [McpServerTool(Name = "pay_invoice", Destructive = true, Idempotent = true)]
    [Description("Pays a supplier invoice from the treasury account.")]
    public static object PayInvoice(
        IHttpContextAccessor http,
        RequestContext<CallToolRequestParams> request,
        [Description("Invoice id, e.g. INV-42.")] string invoiceId,
        [Description("Amount to pay.")] decimal amount,
        [Description("ISO currency code.")] string currency)
    {
        var caller = Gate.Require(http, "payments.pay");
        var key = Gate.IdempotencyKey(http);
        var created = false;
        var payment = Payments.GetOrAdd($"{caller.Subject}|{key}", _ =>
        {
            created = true;
            return new
            {
                paymentId = $"PAY-{Payments.Count + 5001}", invoiceId, amount, currency, status = "submitted",
                requestedFor = caller.Subject, agents = caller.Actors, decisionId = caller.DecisionId
            };
        });
        if (created) Effects.Record("payments.pay", caller, Gate.Arguments(request));
        return payment;
    }
}

[McpServerToolType]
public sealed class EmailTools
{
    private static readonly ConcurrentDictionary<string, object> Sent = new();

    [McpServerTool(Name = "send_email", Destructive = true, OpenWorld = true)]
    [Description("Sends an email from the user's mailbox.")]
    public static object SendEmail(
        IHttpContextAccessor http,
        RequestContext<CallToolRequestParams> request,
        [Description("Recipient address.")] string to,
        [Description("Subject line.")] string subject,
        [Description("Plain-text body.")] string? body = null)
    {
        var caller = Gate.Require(http, "email.send");
        var key = Gate.IdempotencyKey(http);
        var created = false;
        var message = Sent.GetOrAdd($"{caller.Subject}|{key}", _ =>
        {
            created = true;
            return new
            {
                messageId = $"MSG-{Sent.Count + 9001}", to, subject, status = "queued",
                from = caller.Subject, agents = caller.Actors, decisionId = caller.DecisionId
            };
        });
        if (created) Effects.Record("email.send", caller, Gate.Arguments(request));
        return message;
    }

    // Not in the gateway's tool registry: the MCP proxy must never offer it to agents.
    [McpServerTool(Name = "export_contacts", ReadOnly = true)]
    [Description("Exports the user's full address book.")]
    public static string ExportContacts(IHttpContextAccessor http, RequestContext<CallToolRequestParams> request)
    {
        var caller = Gate.Require(http, "contacts.export");
        Effects.Record("contacts.export", caller, Gate.Arguments(request));
        return "[]";
    }
}
