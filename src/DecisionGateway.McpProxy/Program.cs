using DecisionGateway.Abstractions;
using DecisionGateway.Enforcement.Core;
using DecisionGateway.McpProxy;
using DecisionGateway.Registry.Client;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Options;

// Gateway MCP proxy (policy enforcement point) for MCP tools. Agents connect to /mcp with their gateway token.
var builder = WebApplication.CreateBuilder(args);
builder.AddServiceDefaults();
builder.Services.AddGatewayEnforcement(builder.Configuration);
builder.Services.Configure<McpProxyOptions>(builder.Configuration.GetSection(McpProxyOptions.Section));
builder.Services.AddHttpContextAccessor();
builder.Services.AddHttpClient("upstream-mcp");

// Tools come from the registry (Gateway:Registry: the git manifest, or the registry service live).
builder.Services.AddGatewayRegistry(builder.Configuration);
builder.Services.AddSingleton<UpstreamCatalog>();
builder.Services.AddSingleton<GatewayMcpHandlers>();

// Agent tokens are checked here too, so a missing or bad token gets a 401 that points to the
// RFC 9728 metadata before any MCP processing. The decision service validates them again on every call.
var auth = builder.Configuration.GetSection("Gateway:Auth");
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(o =>
{
    o.MapInboundClaims = false;
    o.MetadataAddress = auth["MetadataAddress"] ?? "http://localhost:5100/.well-known/openid-configuration";
    o.RequireHttpsMetadata = auth.GetValue("RequireHttpsMetadata", true);
    o.TokenValidationParameters.ValidIssuer = auth["Issuer"] ?? "https://sts.decision-gateway.local";
    o.TokenValidationParameters.ValidAudience = "decision-gateway";
    o.TokenValidationParameters.ValidTypes = ["at+jwt"];
    o.TokenValidationParameters.ValidAlgorithms = ["RS256"];
    o.Events = new JwtBearerEvents
    {
        // DPoP-bound tokens (P2.8) come as "DPoP <token>"; the handler itself only reads Bearer.
        OnMessageReceived = m =>
        {
            var (scheme, token) = Dpop.ParseAuthorization(m.Request.Headers.Authorization);
            if (scheme == Dpop.Scheme) m.Token = token;
            return Task.CompletedTask;
        },
        // Every POST to /mcp carries a fresh proof from the token's key: a captured token alone is refused.
        OnTokenValidated = v =>
        {
            var check = v.HttpContext.RequestServices.GetRequiredService<DpopGuard>().Check(v.HttpContext);
            if (!check.Ok) v.Fail(check.Description!);
            return Task.CompletedTask;
        },
        OnChallenge = async c =>
        {
            c.HandleResponse();
            c.Response.StatusCode = StatusCodes.Status401Unauthorized;
            var metadata = $"resource_metadata=\"{ResourceMetadata.Url(c.Request)}\"";
            if (c.HttpContext.Items.Values.OfType<DpopCheck>().FirstOrDefault() is { Ok: false } failed)
            {
                c.Response.Headers.WWWAuthenticate = $"{Dpop.Challenge(failed.Error!, failed.Description!)}, {metadata}";
                await c.Response.WriteAsJsonAsync(new { error = failed.Error, error_description = failed.Description });
                return;
            }
            var error = c.AuthenticateFailure is null ? "" : ", error=\"invalid_token\"";
            c.Response.Headers.WWWAuthenticate = $"Bearer {metadata}{error}, {Dpop.Scheme} {metadata}, algs=\"{Dpop.Algorithm}\"";
        }
    };
});
builder.Services.AddAuthorization();

builder.Services.AddMcpServer(o => o.ServerInfo = new() { Name = "decision-gateway", Version = "1.0.0" })
    .WithHttpTransport(t => t.Stateless = true)
    .WithListToolsHandler((r, ct) => r.Services!.GetRequiredService<GatewayMcpHandlers>().ListToolsAsync(r, ct))
    .WithCallToolHandler((r, ct) => r.Services!.GetRequiredService<GatewayMcpHandlers>().CallToolAsync(r, ct));

var app = builder.Build();
// DPoP nonces (P3.7, RFC 9449 section 8), when required: every response carries the nonce for the next proof.
app.Use((http, next) =>
{
    if (http.RequestServices.GetRequiredService<DpopGuard>().CurrentNonce is { } nonce)
        http.Response.OnStarting(() => { http.Response.Headers[Dpop.NonceHeader] = nonce; return Task.CompletedTask; });
    return next(http);
});
app.UseAuthentication();
app.UseAuthorization();
app.MapDefaultEndpoints();

// RFC 9728 protected resource metadata, at the root and path-suffixed forms.
app.MapGet("/.well-known/oauth-protected-resource", ResourceMetadata.Handle);
app.MapGet("/.well-known/oauth-protected-resource/mcp", ResourceMetadata.Handle);

// Operator view of the upstream catalogue: which tools are offered and why the others are not.
app.MapGet("/", async (UpstreamCatalog catalog, CancellationToken ct) => Results.Ok(new
{
    service = "decision-gateway-mcp-proxy",
    endpoint = "/mcp",
    tools = (await catalog.GetAsync(ct)).Values.Select(e => new
    {
        tool = e.Tool.Id, server = e.Tool.Mcp!.Server, upstreamName = e.Tool.Mcp.Tool,
        status = e.Status.ToString(), pinned = e.Tool.Mcp.Pin, current = e.CurrentPin, e.Error
    })
}));

app.MapMcp("/mcp").RequireAuthorization();
app.Run();

static class ResourceMetadata
{
    public static string Url(HttpRequest r) => $"{r.Scheme}://{r.Host}/.well-known/oauth-protected-resource/mcp";

    public static IResult Handle(HttpRequest r, IOptions<McpProxyOptions> o) => Results.Json(new Dictionary<string, object>
    {
        ["resource"] = o.Value.PublicResource ?? $"{r.Scheme}://{r.Host}/mcp",
        ["authorization_servers"] = new[] { o.Value.AuthorizationServer },
        ["bearer_methods_supported"] = new[] { "header" },
        // RFC 9728: agents of tier 2 and up get DPoP-bound tokens; the others may still use Bearer.
        ["dpop_signing_alg_values_supported"] = Dpop.Algorithms,
        ["dpop_bound_access_tokens_required"] = false,
        ["scopes_supported"] = new[] { "payments.pay", "email.send" },
        ["resource_name"] = "Decision Gateway MCP proxy"
    });
}
