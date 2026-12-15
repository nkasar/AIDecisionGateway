using DecisionGateway.SiemExport;
using Microsoft.Extensions.Options;

// SIEM export (P3.6): the decision audit, the approval log and the registry change log, in the order they were
// written, as signed JSON batches (ES256 JWS) to a SIEM webhook. Positions are kept, so an outage loses nothing.
var builder = WebApplication.CreateBuilder(args);
builder.AddServiceDefaults();

builder.Services.Configure<SiemExportOptions>(builder.Configuration.GetSection(SiemExportOptions.Section));
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<BatchSigner>();
builder.Services.AddSingleton<ExportState>();
builder.Services.AddSingleton<ServiceTokens>();
builder.Services.AddHttpClient(ServiceTokens.HttpClientName);
builder.Services.AddHttpClient(SiemExporter.WebhookClient);
builder.Services.AddHttpClient("sources");

var o = builder.Configuration.GetSection(SiemExportOptions.Section).Get<SiemExportOptions>() ?? new();
void Source(string? url, string stream, string path, string audience, string scope, string position)
{
    if (string.IsNullOrWhiteSpace(url)) return;
    builder.Services.AddSingleton<ISiemSource>(sp => new HttpSiemSource(stream, url.TrimEnd('/') + path, audience, scope, position,
        sp.GetRequiredService<IHttpClientFactory>().CreateClient("sources"), sp.GetRequiredService<ServiceTokens>()));
}
Source(o.DecisionsUrl, "decisions", "/v1/audit/feed", "decision-gateway", "audit.export", "sequence");
Source(o.ApprovalsUrl, "approvals", "/v1/events?order=asc", "approvals", "approvals.read", "revision");
Source(o.RegistryUrl, "registry", "/v1/events?order=asc", "registry", "registry.read", "revision");

builder.Services.AddSingleton<SiemExporter>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<SiemExporter>());

var app = builder.Build();
if (string.IsNullOrWhiteSpace(app.Services.GetRequiredService<IOptions<SiemExportOptions>>().Value.WebhookUrl))
    throw new InvalidOperationException("SiemExport:WebhookUrl is not set.");

app.MapDefaultEndpoints();
// The SIEM fetches the public key that signs batches from here.
app.MapGet("/.well-known/jwks.json", (BatchSigner signer) => Results.Ok(signer.Jwks()));
app.MapGet("/status", (SiemExporter exporter) => exporter.Status());
app.Run();
