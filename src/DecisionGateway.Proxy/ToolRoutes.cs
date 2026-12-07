using System.Text.Json;
using System.Text.RegularExpressions;
using DecisionGateway.Abstractions;
using Yarp.ReverseProxy.Configuration;

namespace DecisionGateway.Proxy;

/// <summary>Builds YARP routes and clusters from the tool manifests' <c>http</c> bindings.</summary>
public static partial class ToolRoutes
{
    public const string Prefix = "/tools";
    public const string ToolMetadataKey = "gateway.tool";

    public static IReadOnlyList<ToolDescriptor> LoadTools(string path)
    {
        var json = new JsonSerializerOptions(JsonSerializerDefaults.Web) { ReadCommentHandling = JsonCommentHandling.Skip };
        return JsonSerializer.Deserialize<List<ToolDescriptor>>(File.ReadAllText(path), json)
               ?? throw new InvalidOperationException($"Tool manifest is empty: {path}");
    }

    /// <summary>Only approved tools with an HTTP binding get a route; everything else is 404 at the proxy.</summary>
    public static IReadOnlyList<RouteConfig> Routes(IEnumerable<ToolDescriptor> tools) => tools
        .Where(t => t.Http is not null && t.Status == LifecycleStatus.Approved)
        .Select(t => new RouteConfig
        {
            RouteId = t.Id,
            ClusterId = t.Http!.Cluster,
            Match = new RouteMatch { Path = Prefix + t.Http.Path, Methods = [t.Http.Method.ToUpperInvariant()] },
            Metadata = new Dictionary<string, string> { [ToolMetadataKey] = t.Id },
            Transforms =
            [
                new Dictionary<string, string> { ["PathPattern"] = t.Http.Path },
                // The agent's token never reaches the tool: the enforcement step replaces Authorization.
                new Dictionary<string, string> { ["RequestHeaderRemove"] = "X-Pep-Authorization" },
                new Dictionary<string, string> { ["RequestHeaderRemove"] = "Cookie" }
            ]
        })
        .ToList();

    public static IReadOnlyList<ClusterConfig> Clusters(IReadOnlyList<RouteConfig> routes, IConfiguration clusters) => routes
        .Select(r => r.ClusterId!)
        .Distinct()
        .Select(id => new ClusterConfig
        {
            ClusterId = id,
            Destinations = new Dictionary<string, DestinationConfig>
            {
                ["primary"] = new() { Address = clusters[id] ?? throw new InvalidOperationException($"Proxy:Clusters:{id} is not configured.") }
            }
        })
        .ToList();

    public static IEnumerable<string> RouteParameters(string template) =>
        RouteParameterPattern().Matches(template).Select(m => m.Groups[1].Value);

    [GeneratedRegex(@"\{([A-Za-z0-9_]+)\}")]
    private static partial Regex RouteParameterPattern();
}
