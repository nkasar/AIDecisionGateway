using DecisionGateway.Abstractions;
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
    // Look the tool up again: the registry may have changed since this route was built.
    var tool = await http.RequestServices.GetRequiredService<IRegistry>().GetToolAsync(route.Metadata![ToolRoutes.ToolMetadataKey], http.RequestAborted);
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
    await next();
}));

app.Run();
