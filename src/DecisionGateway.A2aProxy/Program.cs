using DecisionGateway.A2aProxy;
using DecisionGateway.Abstractions;
using DecisionGateway.Enforcement.Core;
using DecisionGateway.Registry.Client;
using Microsoft.AspNetCore.Authentication.JwtBearer;

// Gateway A2A proxy (P3.5): the enforcement point for one agent asking another. Agents send A2A JSON-RPC to
// /a2a/{agent} with their gateway token; each message is decided before it is forwarded.
var builder = WebApplication.CreateBuilder(args);
builder.AddServiceDefaults();
builder.Services.AddGatewayEnforcement(builder.Configuration);
builder.Services.Configure<A2aProxyOptions>(builder.Configuration.GetSection(A2aProxyOptions.Section));
// Agents and their pinned cards come from the registry (Gateway:Registry: the git manifest, or the registry service live).
builder.Services.AddGatewayRegistry(builder.Configuration);
// No redirects: a server can't move the proxy to another host after its card was checked.
// No retries either: a message sent twice could be acted on twice. A2aForwarder keeps the time.
#pragma warning disable EXTEXP0001 // RemoveAllResilienceHandlers
builder.Services.AddHttpClient(nameof(A2aForwarder), c => c.Timeout = Timeout.InfiniteTimeSpan)
    .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false })
    .RemoveAllResilienceHandlers();
#pragma warning restore EXTEXP0001
builder.Services.AddHttpClient(AgentCards.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false });
builder.Services.AddSingleton<AgentCards>();
builder.Services.AddSingleton<A2aForwarder>();

// Agent tokens and their DPoP proofs are checked here, as at the MCP proxy; the decision service trusts that check.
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
        OnMessageReceived = m =>
        {
            var (scheme, token) = Dpop.ParseAuthorization(m.Request.Headers.Authorization);
            if (scheme == Dpop.Scheme) m.Token = token;
            return Task.CompletedTask;
        },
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
            if (c.HttpContext.Items.Values.OfType<DpopCheck>().FirstOrDefault() is { Ok: false } failed)
            {
                c.Response.Headers.WWWAuthenticate = Dpop.Challenge(failed.Error!, failed.Description!);
                await c.Response.WriteAsJsonAsync(new { error = failed.Error, error_description = failed.Description });
                return;
            }
            var error = c.AuthenticateFailure is null ? "" : " error=\"invalid_token\",";
            c.Response.Headers.WWWAuthenticate = $"Bearer{error} realm=\"a2a\", {Dpop.Scheme} algs=\"{Dpop.Algorithm}\"";
        }
    };
});
builder.Services.AddAuthorization();

var app = builder.Build();
app.Use((http, next) =>
{
    if (http.RequestServices.GetRequiredService<DpopGuard>().CurrentNonce is { } nonce)
        http.Response.OnStarting(() => { http.Response.Headers[Dpop.NonceHeader] = nonce; return Task.CompletedTask; });
    return next(http);
});
app.UseAuthentication();
app.UseAuthorization();
app.MapDefaultEndpoints();

// Operator view: which agents can be asked, and each card's current pin (what a reviewer approves).
app.MapGet("/", async (AgentCards cards, CancellationToken ct) => Results.Ok(new
{
    service = "decision-gateway-a2a-proxy",
    endpoint = "/a2a/{agent}",
    methods = new[] { A2aForwarder.SendMethod, A2aForwarder.StreamMethod },
    agents = (await cards.ListAsync(Tenancy.Default, ct)).Select(e => new
    {
        agent = e.Agent.Id, server = e.Agent.A2a!.Server, status = e.Status.ToString(), pinned = e.Agent.A2a.Pin, current = e.CurrentPin,
        name = e.Card?["name"]?.ToString(), streaming = e.Streams, endpoint = e.Endpoint?.ToString(), e.Error
    })
}));

app.MapPost("/a2a/{agent}", (string agent, HttpContext http, A2aForwarder forwarder, CancellationToken ct) =>
    forwarder.ForwardAsync(http, agent, ct)).RequireAuthorization();

app.Run();

// Entry point for tests (WebApplicationFactory).
public partial class Program;
