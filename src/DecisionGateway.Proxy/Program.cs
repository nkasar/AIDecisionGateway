using DecisionGateway.Abstractions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using DecisionGateway.Enforcement.Core;
using DecisionGateway.Proxy;
using DecisionGateway.Registry.Client;
using Yarp.ReverseProxy.Configuration;
using Yarp.ReverseProxy.Model;

// Gateway proxy (policy enforcement point) for HTTP tools. For every call:
// agent token -> decision (PDP) -> obligations -> 60 s tool token (STS) -> forward to the tool.
// Routes come from the registry (Gateway:Registry: the git manifest, or the registry service live).
var builder = WebApplication.CreateBuilder(args);
builder.AddServiceDefaults();
builder.Services.AddGatewayEnforcement(builder.Configuration);
builder.Services.AddGatewayRegistry(builder.Configuration);
builder.Services.AddReverseProxy().LoadFromMemory([], []);
builder.Services.AddHostedService<ToolRouteUpdater>();

// The agent token's signature is checked here before its tenant picks the tool (P3.10): a forged tid must get the
// same 401 as any bad token, not a 404 that tells an outsider which tools another tenant has. The DPoP proof and
// the decision are still checked by the enforcer, and the decision service validates the token again.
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
        }
    };
});

var app = builder.Build();
app.MapDefaultEndpoints();
app.MapGet("/", (InMemoryConfigProvider routes, IRegistryChangeFeed feed) => Results.Ok(new
{
    service = "decision-gateway-proxy",
    registry = new { feed.Revision, feed.IsLoaded },
    tools = routes.GetConfig().Routes.Select(r => new { tool = r.RouteId, r.Match.Methods, r.Match.Path })
}));

app.MapReverseProxy(proxy => proxy.Use(async (http, next) =>
{
    var route = http.GetReverseProxyFeature().Route.Config;
    // Only a token with a valid signature names a tenant; anything else is refused before the lookup.
    var caller = await http.AuthenticateAsync(JwtBearerDefaults.AuthenticationScheme);
    if (!caller.Succeeded)
    {
        http.Response.Headers.WWWAuthenticate = $"Bearer error=\"invalid_token\", {Dpop.Scheme} algs=\"{Dpop.Algorithm}\"";
        await Results.Json(new { error = "invalid_token", message = "The agent token was not accepted." }, statusCode: StatusCodes.Status401Unauthorized).ExecuteAsync(http);
        return;
    }
    // Look the tool up again: the registry may have changed since this route was built. In the caller's tenant (P3.9):
    // another tenant's agent finds no tool here, even one with the same name.
    var tenant = caller.Principal.FindFirst("tid")?.Value is { Length: > 0 } tid ? tid : Tenancy.Default;
    var tool = await http.RequestServices.GetRequiredService<IRegistry>().ForTenant(tenant)
        .GetToolAsync(route.Metadata![ToolRoutes.ToolMetadataKey], http.RequestAborted);
    if (tool is not { Status: LifecycleStatus.Approved, Http: not null })
    {
        await Results.NotFound().ExecuteAsync(http);
        return;
    }
    var enforcer = http.RequestServices.GetRequiredService<Enforcer>();
    var result = await enforcer.EnforceAsync(http, tool, ToolRoutes.RouteParameters(tool.Http.Path));
    if (!result.Forward)
    {
        if (result.WwwAuthenticate is { } challenge) http.Response.Headers.WWWAuthenticate = challenge;
        await Results.Json(result.Body, statusCode: result.StatusCode).ExecuteAsync(http);
        return;
    }
    http.Request.Headers.Authorization = "Bearer " + result.ToolToken;
    DpopGuard.StripProof(http.Request);
    if (result.Plan?.OutputMaxBytes is not { } maxBytes)
    {
        await next();
        ReportFailure(http, result);
        return;
    }

    // Output obligations (P3.4): hold the tool's response, check it, and only then answer the agent.
    http.Request.Headers.AcceptEncoding = "identity";
    var agentBody = http.Response.Body;
    var held = new HeldResponse(maxBytes);
    http.Response.Body = held;
    try { await next(); }
    finally { http.Response.Body = agentBody; }
    ReportFailure(http, result);

    var outputs = http.RequestServices.GetRequiredService<OutputEnforcer>();
    var (content, readable) = HeldResponse.Parse(held, http.Response.ContentType);
    var outcome = readable || held.Length == 0
        ? held.Length == 0 && !result.Plan.CheckOutput ? new OutputOutcome(false, null)
          : await outputs.ApplyAsync(result, tool, content, held.Length, "http", http.RequestAborted)
        : new OutputOutcome(true, null, OutputOutcome.WithheldError, "The tool returned content the output checks can't read (not JSON or text); it was withheld.");

    http.Response.Headers.ContentLength = null;
    http.Response.Headers.Remove("Content-Encoding");
    if (outcome.Check is { } check) http.Response.Headers["X-Gateway-Output-Check"] = check.CheckId;
    if (outcome.Withheld)
    {
        http.Response.Headers.Remove("Content-Type");
        await Results.Json(new { error = outcome.Error, message = outcome.Message, decisionId = result.Decision!.DecisionId, checkId = outcome.Check?.CheckId,
            reasons = outcome.Check?.Reasons }, statusCode: StatusCodes.Status502BadGateway).ExecuteAsync(http);
        return;
    }
    if (held.Length == 0) return;
    var bytes = outcome.Content is System.Text.Json.Nodes.JsonValue v && v.TryGetValue<string>(out var text) && http.Response.ContentType?.Contains("json", StringComparison.OrdinalIgnoreCase) != true
        ? System.Text.Encoding.UTF8.GetBytes(text)
        : System.Text.Encoding.UTF8.GetBytes(outcome.Content?.ToJsonString(OutputJson.Relaxed) ?? "null");
    http.Response.ContentLength = bytes.Length;
    await http.Response.Body.WriteAsync(bytes, http.RequestAborted);
}));

app.Run();

// P3.6: a 5xx from the tool, or YARP's 502/504 when it can't be reached, counts towards the agent's recent errors.
static void ReportFailure(HttpContext http, EnforcementResult result)
{
    if (http.Response.StatusCode < 500 || result.Decision is not { } decision) return;
    var error = http.Features.Get<Yarp.ReverseProxy.Forwarder.IForwarderErrorFeature>() is { } f ? f.Error.ToString() : null;
    http.RequestServices.GetRequiredService<ToolFailureReporter>().Failed(result.AgentToken, decision.DecisionId, http.Response.StatusCode, error);
}
