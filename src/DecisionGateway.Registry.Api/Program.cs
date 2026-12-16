using System.Security.Claims;
using System.Text.Json.Serialization;
using DecisionGateway.Registry.Api;
using DecisionGateway.Registry.Api.Data;
using DecisionGateway.Registry.Api.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

// Agent and tool registry: agents, tools, grants (agent -> tool access), versions and a hash-chained change log in
// PostgreSQL. Admins (Keycloak users with registry.* roles) change it through this API or the admin UI; the gateway
// services read GET /v1/snapshot every few seconds and apply changes without a restart.
var builder = WebApplication.CreateBuilder(args);
builder.AddServiceDefaults();

builder.Services.Configure<RegistryServiceOptions>(builder.Configuration.GetSection(RegistryServiceOptions.Section));
var connection = builder.Configuration.GetConnectionString("registrydb");
if (string.IsNullOrWhiteSpace(connection)) throw new InvalidOperationException("ConnectionStrings:registrydb is not set.");
builder.Services.AddScoped<TenantScope>();   // P3.9: whose registry this request sees (RegistryEndpoints sets it)
builder.Services.AddDbContext<RegistryDbContext>(o => o.UseNpgsql(connection));
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton(sp =>
{
    var path = sp.GetRequiredService<IOptions<RegistryServiceOptions>>().Value.ModelPath;
    return new PolicyModel(File.ReadAllText(DecisionGateway.Registry.Client.JsonFileRegistry.Resolve(builder.Environment.ContentRootPath, path)));
});
builder.Services.AddScoped<RegistryService>();
builder.Services.AddSingleton<SnapshotCache>();
// P3.7: snapshot requests may wait for the next change (long polling); NOTIFY wakes every replica.
builder.Services.AddSingleton<RegistryChangeSignal>();
builder.Services.AddHostedService<RegistryChangeListener>();
builder.Services.ConfigureHttpJsonOptions(o =>
{
    o.SerializerOptions.Converters.Add(new JsonStringEnumConverter());
    o.SerializerOptions.DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull;
});
builder.Services.AddOpenApi();
builder.Services.AddProblemDetails();
builder.Services.AddRegistryAuth(builder.Configuration);
builder.Services.AddCors(o => o.AddDefaultPolicy(p => p
    .WithOrigins(builder.Configuration.GetSection("Registry:CorsOrigins").Get<string[]>() ?? ["http://localhost:5600", "http://localhost:5173"])
    .AllowAnyHeader().AllowAnyMethod().WithExposedHeaders("ETag")));

var app = builder.Build();

await RegistryStartup.MigrateAndSeedAsync(app.Services, app.Logger, app.Lifetime.ApplicationStopping);

app.UseRegistryProblems();
app.UseCors();
app.UseAuthentication();
app.UseAuthorization();
if (app.Environment.IsDevelopment()) app.MapOpenApi();
app.MapDefaultEndpoints();
app.MapGet("/", () => Results.Ok(new { service = "decision-gateway-registry", docs = "/openapi/v1.json" }));
app.MapRegistryEndpoints();
app.Run();

public partial class Program;
