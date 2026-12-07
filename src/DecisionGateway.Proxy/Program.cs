using DecisionGateway.Abstractions;
using DecisionGateway.Enforcement.Core;
using DecisionGateway.Proxy;
using Yarp.ReverseProxy.Model;

// Gateway proxy (policy enforcement point) for HTTP tools. For every call:
// agent token -> decision (PDP) -> obligations -> 60 s tool token (STS) -> forward to the tool.
var builder = WebApplication.CreateBuilder(args);
builder.AddServiceDefaults();
builder.Services.AddGatewayEnforcement(builder.Configuration);

var manifest = builder.Configuration["Proxy:ToolsPath"] ?? "policies/manifests/tools.json";
if (!Path.IsPathRooted(manifest)) manifest = Path.Combine(AppContext.BaseDirectory, manifest);
var tools = ToolRoutes.LoadTools(manifest).ToDictionary(t => t.Id);
var routes = ToolRoutes.Routes(tools.Values);
builder.Services.AddReverseProxy()
    .LoadFromMemory(routes, ToolRoutes.Clusters(routes, builder.Configuration.GetSection("Proxy:Clusters")));

var app = builder.Build();
app.MapDefaultEndpoints();
app.MapGet("/", () => Results.Ok(new { service = "decision-gateway-proxy", tools = routes.Select(r => new { tool = r.RouteId, r.Match.Methods, r.Match.Path }) }));

app.MapReverseProxy(proxy => proxy.Use(async (http, next) =>
{
    var route = http.GetReverseProxyFeature().Route.Config;
    var tool = tools[route.Metadata![ToolRoutes.ToolMetadataKey]];
    var enforcer = http.RequestServices.GetRequiredService<Enforcer>();

    var result = await enforcer.EnforceAsync(http, tool, ToolRoutes.RouteParameters(tool.Http!.Path));
    if (!result.Forward)
    {
        await Results.Json(result.Body, statusCode: result.StatusCode).ExecuteAsync(http);
        return;
    }
    http.Request.Headers.Authorization = "Bearer " + result.ToolToken;
    await next();
}));

app.Run();
