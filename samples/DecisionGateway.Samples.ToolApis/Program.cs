using System.Collections.Concurrent;
using DecisionGateway.Sdk.AspNetCore;

// One image, two mock tools: Sample:Api = invoices | tickets.
// Each instance accepts only tool tokens for its own audience (Gateway:Tool:Audience).
var builder = WebApplication.CreateBuilder(args);
builder.AddServiceDefaults();
builder.Services.AddGatewayToolAuthentication(builder.Configuration);

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapDefaultEndpoints();

var api = app.Configuration["Sample:Api"] ?? "invoices";

if (api == "invoices")
{
    var invoices = new Dictionary<string, object>
    {
        ["INV-42"] = new { id = "INV-42", supplier = "Fabrikam", amount = 4200.00m, currency = "USD", status = "open" },
        ["INV-77"] = new { id = "INV-77", supplier = "Northwind", amount = 31000.00m, currency = "EUR", status = "open" }
    };

    app.MapGet("/invoices/{invoiceId}", (string invoiceId, HttpContext http) =>
    {
        var caller = http.Caller();
        if (!caller.HasScope("invoices.read")) return Results.Forbid();
        return invoices.TryGetValue(invoiceId, out var inv)
            ? Results.Ok(new { invoice = inv, seenBy = caller })
            : Results.NotFound();
    }).RequireGatewayTool();
}
else
{
    // Idempotency-Key -> ticket: a retried call returns the first result instead of creating a duplicate.
    var tickets = new ConcurrentDictionary<string, Ticket>();

    app.MapPost("/queues/{queue}/tickets", (string queue, NewTicket body, HttpContext http) =>
    {
        var caller = http.Caller();
        if (!caller.HasScope("tickets.write")) return Results.Forbid();
        var key = http.Request.Headers["Idempotency-Key"].ToString();
        if (string.IsNullOrEmpty(key)) return Results.StatusCode(StatusCodes.Status428PreconditionRequired);

        var created = false;
        var ticket = tickets.GetOrAdd($"{caller.Subject}|{key}", _ =>
        {
            created = true;
            return new Ticket($"TCK-{tickets.Count + 1001}", queue, body.Title ?? "", caller.Subject, caller.Actors, caller.DecisionId);
        });
        return created ? Results.Created($"/queues/{queue}/tickets/{ticket.Id}", ticket) : Results.Ok(ticket);
    }).RequireGatewayTool();
}

app.Run();

public sealed record NewTicket(string? Title);
public sealed record Ticket(string Id, string Queue, string Title, string RequestedFor, IReadOnlyList<string> Agents, string DecisionId);
