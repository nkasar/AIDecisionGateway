using System.Text.Json.Serialization;
using DecisionGateway.Approvals.Api;
using DecisionGateway.Approvals.Api.Data;
using DecisionGateway.Approvals.Api.Domain;
using Microsoft.EntityFrameworkCore;

// Approval service: calls that need a human wait here. The decision service opens requests; approvers decide in
// the admin portal; an approval becomes a signed, single-use grant bound to the exact arguments, which the agent
// sends with its retried call.
var builder = WebApplication.CreateBuilder(args);
builder.AddServiceDefaults();

builder.Services.Configure<ApprovalServiceOptions>(builder.Configuration.GetSection(ApprovalServiceOptions.Section));
builder.Services.Configure<GrantOptions>(builder.Configuration.GetSection(GrantOptions.Section));
var connection = builder.Configuration.GetConnectionString("approvaldb");
if (string.IsNullOrWhiteSpace(connection)) throw new InvalidOperationException("ConnectionStrings:approvaldb is not set.");
builder.Services.AddDbContext<ApprovalsDbContext>(o => o.UseNpgsql(connection));
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<GrantSigner>();
builder.Services.AddScoped<ApprovalService>();
builder.Services.AddHostedService<ExpiryService>();
// Confirmations on the user's device (P2.3): Keycloak CIBA in poll mode.
builder.Services.Configure<CibaOptions>(builder.Configuration.GetSection(CibaOptions.Section));
builder.Services.AddHttpClient<ICibaClient, KeycloakCibaClient>(c => c.Timeout = TimeSpan.FromSeconds(10));
builder.Services.AddHostedService<CibaPollService>();
builder.Services.Configure<NotificationOptions>(builder.Configuration.GetSection(NotificationOptions.Section));
builder.Services.AddSingleton<NotificationQueue>();
builder.Services.AddSingleton<INotifier, EmailNotifier>();
builder.Services.AddHostedService<NotificationService>();
builder.Services.ConfigureHttpJsonOptions(o =>
{
    o.SerializerOptions.Converters.Add(new JsonStringEnumConverter());
    o.SerializerOptions.DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull;
});
builder.Services.AddOpenApi();
builder.Services.AddProblemDetails();
builder.Services.AddApprovalsAuth(builder.Configuration);
builder.Services.AddCors(o => o.AddDefaultPolicy(p => p
    .WithOrigins(builder.Configuration.GetSection("Approvals:CorsOrigins").Get<string[]>() ?? ["http://localhost:5600", "http://localhost:5173"])
    .AllowAnyHeader().AllowAnyMethod()));

var app = builder.Build();

await ApprovalsStartup.MigrateAsync(app.Services, app.Logger, app.Lifetime.ApplicationStopping);
_ = app.Services.GetRequiredService<GrantSigner>(); // load or create the signing key now: fail at start, not per request

app.UseApprovalProblems();
app.UseCors();
app.UseAuthentication();
app.UseAuthorization();
if (app.Environment.IsDevelopment()) app.MapOpenApi();
app.MapDefaultEndpoints();
app.MapGet("/", () => Results.Ok(new { service = "decision-gateway-approvals", docs = "/openapi/v1.json" }));
app.MapApprovalEndpoints();
app.Run();

public partial class Program;
