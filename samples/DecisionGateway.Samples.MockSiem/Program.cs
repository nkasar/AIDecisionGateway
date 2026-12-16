using System.Text;
using System.Text.Json;
using DecisionGateway.Samples.MockSiem;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

// DEVELOPMENT ONLY. A stand-in SIEM for the gateway's export (P3.6): POST /ingest takes a signed batch, checks it
// against the exporter's JWKS, and records gaps, duplicates and breaks in the sources' hash chains. GET /stats shows
// them; POST /outage?seconds=30 makes it answer 503 for a while, to show that an outage loses nothing.
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<SiemLedger>();
builder.Services.AddHttpClient();
var app = builder.Build();

var jwksUrl = app.Configuration["MockSiem:JwksUrl"] ?? "http://siem-export:8080/.well-known/jwks.json";
var issuer = app.Configuration["MockSiem:Issuer"] ?? "https://siem-export.decision-gateway.local";
var clock = app.Services.GetRequiredService<TimeProvider>();
var http = app.Services.GetRequiredService<IHttpClientFactory>();
JsonWebKeySet? keys = null;
DateTimeOffset downUntil = DateTimeOffset.MinValue;

async Task<JsonWebKeySet> KeysAsync(bool refresh)
{
    if (keys is null || refresh) keys = new JsonWebKeySet(await http.CreateClient().GetStringAsync(jwksUrl));
    return keys;
}

app.MapPost("/ingest", async (HttpRequest request, SiemLedger ledger) =>
{
    if (clock.GetUtcNow() < downUntil) return Results.StatusCode(503);
    var jws = (await new StreamReader(request.Body, Encoding.ASCII).ReadToEndAsync()).Trim();
    // A batch of 200 decision records is about 600 KB of JWS, over the handler's 250 KB default; a real SIEM sets its own cap.
    var handler = new JsonWebTokenHandler { MaximumTokenSizeInBytes = 16 * 1024 * 1024 };
    TokenValidationResult result = null!;
    foreach (var refresh in new[] { false, true }) // a new key: fetch the JWKS again once
    {
        result = await handler.ValidateTokenAsync(jws, new TokenValidationParameters
        {
            ValidIssuer = issuer, ValidateAudience = false, ValidateLifetime = false, RequireExpirationTime = false,
            ValidTypes = ["siem-batch+jws"], ValidAlgorithms = [SecurityAlgorithms.EcdsaSha256],
            IssuerSigningKeys = (await KeysAsync(refresh)).GetSigningKeys()
        });
        if (result.IsValid) break;
    }
    if (!result.IsValid)
    {
        ledger.Reject(result.Exception?.Message ?? "invalid signature");
        return Results.BadRequest(new { error = "invalid_batch", error_description = result.Exception?.Message });
    }
    var payload = Encoding.UTF8.GetString(Base64UrlEncoder.DecodeBytes(((JsonWebToken)result.SecurityToken).EncodedPayload));
    using var doc = JsonDocument.Parse(payload);
    var applied = ledger.Apply(doc.RootElement);
    if (applied.Gap is not null || applied.ChainBreaks.Count > 0)
        app.Logger.LogWarning("Batch {Batch} of {Stream}: gap {Gap}, chain breaks {Breaks}",
            doc.RootElement.GetProperty("batch").GetInt64(), doc.RootElement.GetProperty("stream").GetString(), applied.Gap, applied.ChainBreaks);
    return Results.Ok(applied);
});

app.MapGet("/stats", (SiemLedger ledger) => ledger.Stats());
app.MapPost("/outage", (int? seconds) =>
{
    downUntil = clock.GetUtcNow().AddSeconds(Math.Clamp(seconds ?? 30, 0, 600));
    return Results.Ok(new { downUntil });
});
app.MapGet("/health", () => "ok");
app.Run();
