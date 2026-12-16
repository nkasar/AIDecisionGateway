using System.Text.Json;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Registry.Client;

/// <summary>
/// Agent and tool manifests loaded once from the JSON files in git. Used by unit tests, offline runs and as the
/// registry service's seed. Never changes while the process runs; live changes need the HTTP registry.
/// </summary>
public sealed class JsonFileRegistry : IRegistry, IRegistryChangeFeed
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { ReadCommentHandling = JsonCommentHandling.Skip };

    private readonly SnapshotIndex _index;

    public JsonFileRegistry(IOptions<RegistryOptions> options, IHostEnvironment env)
    {
        var o = options.Value;
        var agentsPath = Resolve(env.ContentRootPath, o.AgentsPath);
        // Enforcement points ship only the tool manifest; an absent agent file is an empty agent list.
        var agents = File.Exists(agentsPath) ? Load<AgentDescriptor>(agentsPath) : [];
        var domainsPath = Resolve(env.ContentRootPath, o.DomainsPath);
        _index = new SnapshotIndex("file", agents, Load<ToolDescriptor>(Resolve(env.ContentRootPath, o.ToolsPath)),
            File.Exists(domainsPath) ? Load<DomainList>(domainsPath) : null);
    }

    internal JsonFileRegistry(IEnumerable<AgentDescriptor> agents, IEnumerable<ToolDescriptor> tools, IEnumerable<DomainList>? domainLists = null) =>
        _index = new SnapshotIndex("file", agents, tools, domainLists);

    public string Revision => _index.Revision;
    public bool IsLoaded => true;
    public event Action<string>? Changed { add { } remove { } }

    /// <summary>The manifest files are the default tenant's registry; any other tenant's is empty (P3.9).</summary>
    public IRegistry ForTenant(string tenant) => new TenantRegistry(_ => ValueTask.FromResult(_index), tenant);

    public ValueTask<AgentDescriptor?> GetAgentAsync(string agentId, CancellationToken ct = default) =>
        ValueTask.FromResult(_index.For(Tenancy.Default).Agents.GetValueOrDefault(agentId));

    public ValueTask<ToolDescriptor?> GetToolAsync(string toolId, CancellationToken ct = default) =>
        ValueTask.FromResult(_index.For(Tenancy.Default).Tools.GetValueOrDefault(toolId));

    public ValueTask<IReadOnlyList<AgentDescriptor>> ListAgentsAsync(CancellationToken ct = default) => ValueTask.FromResult(_index.For(Tenancy.Default).AgentList);

    public ValueTask<IReadOnlyList<ToolDescriptor>> ListToolsAsync(CancellationToken ct = default) => ValueTask.FromResult(_index.For(Tenancy.Default).ToolList);

    public ValueTask<DomainList?> GetDomainListAsync(string name, CancellationToken ct = default) =>
        ValueTask.FromResult(_index.For(Tenancy.Default).DomainLists.GetValueOrDefault(name));

    public static string Resolve(string contentRoot, string path) =>
        Path.IsPathRooted(path) ? path
            : File.Exists(Path.Combine(contentRoot, path)) ? Path.Combine(contentRoot, path)
            : Path.Combine(AppContext.BaseDirectory, path);

    public static List<T> Load<T>(string path)
    {
        if (!File.Exists(path)) throw new FileNotFoundException($"Manifest file not found: {path}", path);
        return JsonSerializer.Deserialize<List<T>>(File.ReadAllText(path), Json)
               ?? throw new InvalidOperationException($"Manifest file is empty: {path}");
    }
}
