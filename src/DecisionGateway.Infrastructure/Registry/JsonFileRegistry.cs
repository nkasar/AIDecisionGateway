using System.Collections.Frozen;
using System.Text.Json;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Infrastructure.Registry;

public sealed class RegistryOptions
{
    public const string Section = "Gateway:Registry";
    public string AgentsPath { get; set; } = "policies/manifests/agents.json";
    public string ToolsPath { get; set; } = "policies/manifests/tools.json";
}

/// <summary>
/// Phase 0 registry: agent and tool manifests loaded once from JSON files (kept in git) into
/// frozen in-memory dictionaries. Lookups are lock-free and need no further caching.
/// </summary>
public sealed class JsonFileRegistry : IRegistry
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { ReadCommentHandling = JsonCommentHandling.Skip };

    private readonly FrozenDictionary<string, AgentDescriptor> _agents;
    private readonly FrozenDictionary<string, ToolDescriptor> _tools;

    public JsonFileRegistry(IOptions<RegistryOptions> options, IHostEnvironment env)
    {
        _agents = Load<AgentDescriptor>(Resolve(env, options.Value.AgentsPath)).ToFrozenDictionary(a => a.Id, StringComparer.Ordinal);
        _tools = Load<ToolDescriptor>(Resolve(env, options.Value.ToolsPath)).ToFrozenDictionary(t => t.Id, StringComparer.Ordinal);
    }

    internal JsonFileRegistry(IEnumerable<AgentDescriptor> agents, IEnumerable<ToolDescriptor> tools)
    {
        _agents = agents.ToFrozenDictionary(a => a.Id, StringComparer.Ordinal);
        _tools = tools.ToFrozenDictionary(t => t.Id, StringComparer.Ordinal);
    }

    public ValueTask<AgentDescriptor?> GetAgentAsync(string agentId, CancellationToken ct = default) =>
        ValueTask.FromResult(_agents.GetValueOrDefault(agentId));

    public ValueTask<ToolDescriptor?> GetToolAsync(string toolId, CancellationToken ct = default) =>
        ValueTask.FromResult(_tools.GetValueOrDefault(toolId));

    public ValueTask<IReadOnlyList<AgentDescriptor>> ListAgentsAsync(CancellationToken ct = default) =>
        ValueTask.FromResult<IReadOnlyList<AgentDescriptor>>(_agents.Values.OrderBy(a => a.Id).ToList());

    public ValueTask<IReadOnlyList<ToolDescriptor>> ListToolsAsync(CancellationToken ct = default) =>
        ValueTask.FromResult<IReadOnlyList<ToolDescriptor>>(_tools.Values.OrderBy(t => t.Id).ToList());

    private static string Resolve(IHostEnvironment env, string path) =>
        Path.IsPathRooted(path) ? path
            : File.Exists(Path.Combine(env.ContentRootPath, path)) ? Path.Combine(env.ContentRootPath, path)
            : Path.Combine(AppContext.BaseDirectory, path);

    private static List<T> Load<T>(string path)
    {
        if (!File.Exists(path)) throw new FileNotFoundException($"Manifest file not found: {path}", path);
        return JsonSerializer.Deserialize<List<T>>(File.ReadAllText(path), Json)
               ?? throw new InvalidOperationException($"Manifest file is empty: {path}");
    }
}
