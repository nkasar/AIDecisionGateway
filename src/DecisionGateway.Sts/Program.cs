using DecisionGateway.Sts;
using DecisionGateway.Registry.Client;
using Microsoft.Extensions.Options;

var builder = WebApplication.CreateBuilder(args);
builder.AddServiceDefaults();
builder.Services.Configure<StsOptions>(builder.Configuration.GetSection(StsOptions.Section));
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddHttpClient("jwks", c => c.Timeout = TimeSpan.FromSeconds(5));
builder.Services.AddSingleton<SigningKeyStore>();
builder.Services.AddSingleton<ExternalIssuers>();
builder.Services.AddSingleton<TokenService>();

// Agent registry check (optional): with Gateway:Registry configured, agent clients get tokens only while Approved.
// The STS reads the registry service with a token it signs itself.
if (builder.Configuration.GetSection(RegistryOptions.Section).Exists())
{
    builder.Services.AddSingleton<IRegistryTokenSource, StsRegistryTokenSource>();
    builder.Services.AddGatewayRegistry(builder.Configuration);
}

var app = builder.Build();
app.MapDefaultEndpoints();

var opts = app.Services.GetRequiredService<IOptions<StsOptions>>().Value;
app.Services.GetRequiredService<SigningKeyStore>(); // load or create keys at startup, not on the first request
if (opts.EnableDevLogin && !app.Environment.IsDevelopment())
    throw new InvalidOperationException("Sts:EnableDevLogin is only allowed in the Development environment.");

app.MapGet("/.well-known/openid-configuration", (HttpRequest req) =>
{
    var baseUrl = $"{req.Scheme}://{req.Host}";
    return Results.Ok(new
    {
        issuer = opts.Issuer,
        jwks_uri = $"{baseUrl}/.well-known/jwks.json",
        token_endpoint = $"{baseUrl}/connect/token",
        grant_types_supported = new[] { "client_credentials", TokenService.TokenExchangeGrant },
        token_endpoint_auth_methods_supported = new[] { "client_secret_post", "client_secret_basic" },
        id_token_signing_alg_values_supported = new[] { "RS256" }
    });
});

app.MapGet("/.well-known/jwks.json", (TokenService tokens) => Results.Ok(tokens.Jwks()));

app.MapPost("/connect/token", async (HttpRequest req, TokenService tokens) =>
{
    var form = await req.ReadFormAsync();
    var (clientId, clientSecret) = ClientAuth(req, form);
    try
    {
        var client = tokens.AuthenticateClient(clientId, clientSecret);
        var grant = form["grant_type"].ToString();
        if (grant == "client_credentials" && string.IsNullOrEmpty(form["audience"]) || grant == TokenService.TokenExchangeGrant && string.IsNullOrEmpty(form["audience"]))
            await tokens.CheckAgentAsync(client, req.HttpContext.RequestAborted);
        var result = form["grant_type"].ToString() switch
        {
            "client_credentials" => tokens.ClientCredentials(client, form["scope"], form["audience"]),
            TokenService.TokenExchangeGrant when !string.IsNullOrEmpty(form["audience"]) =>
                await tokens.ToolTokenAsync(client, form["subject_token"], form["subject_token_type"], form["audience"], form["scope"],
                    form["decision_id"], int.TryParse(form["ttl"], out var ttl) ? ttl : null),
            TokenService.TokenExchangeGrant => await tokens.ExchangeAsync(client, form["subject_token"], form["subject_token_type"], form["scope"], form["task_id"]),
            _ => throw new TokenError("unsupported_grant_type", "Use client_credentials or token-exchange.")
        };
        return Results.Ok(new
        {
            access_token = result.AccessToken,
            issued_token_type = TokenService.AccessTokenType,
            token_type = "Bearer",
            expires_in = result.ExpiresIn,
            scope = result.Scope
        });
    }
    catch (TokenError e)
    {
        return Results.Json(new { error = e.Error, error_description = e.Message },
            statusCode: e.Error switch { "invalid_client" => 401, "temporarily_unavailable" => 503, _ => 400 });
    }
}).DisableAntiforgery();

if (opts.EnableDevLogin)
{
    // Stand-in for an OIDC sign-in in the walking skeleton. Development only.
    app.MapPost("/dev/login", (DevLoginRequest body, TokenService tokens) =>
    {
        try
        {
            var r = tokens.DevLogin(body.Username, body.Mfa);
            return Results.Ok(new { access_token = r.AccessToken, token_type = "Bearer", expires_in = r.ExpiresIn, scope = r.Scope });
        }
        catch (TokenError e)
        {
            return Results.BadRequest(new { error = e.Error, error_description = e.Message });
        }
    });
}

app.Run();

static (string? Id, string? Secret) ClientAuth(HttpRequest req, IFormCollection form)
{
    var header = req.Headers.Authorization.ToString();
    if (header.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
    {
        try
        {
            var decoded = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(header[6..].Trim()));
            var i = decoded.IndexOf(':');
            if (i > 0) return (Uri.UnescapeDataString(decoded[..i]), Uri.UnescapeDataString(decoded[(i + 1)..]));
        }
        catch (FormatException) { }
        return (null, null);
    }
    return (form["client_id"], form["client_secret"]);
}

public sealed record DevLoginRequest(string Username, bool Mfa = false);

// Entry point for integration tests (WebApplicationFactory).
public partial class Program;
