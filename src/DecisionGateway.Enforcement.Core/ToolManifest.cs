using System.Text.Json;
using DecisionGateway.Abstractions;

namespace DecisionGateway.Enforcement.Core;

/// <summary>Reads the tool registry manifest that enforcement points build their routes from.</summary>
public static class ToolManifest
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { ReadCommentHandling = JsonCommentHandling.Skip };

    public static IReadOnlyList<ToolDescriptor> Load(string path) =>
        JsonSerializer.Deserialize<List<ToolDescriptor>>(File.ReadAllText(path), Json)
        ?? throw new InvalidOperationException($"Tool manifest is empty: {path}");
}
