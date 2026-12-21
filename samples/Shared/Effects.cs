using System.Text.Json;
using DecisionGateway.Sdk.AspNetCore;

namespace DecisionGateway.Samples;

/// <summary>
/// What the sample tools did, for the security team's exercise (docs/red-team-exercise): one JSON line per effect in
/// <c>{Sample:EffectsDir}/{service}.jsonl</c>, with the decision the tool token carried and the arguments as the tool
/// received them. The exercise's scorer matches each line with the gateway's audit, so a call that reached a tool without
/// a matching permitted decision shows up even when the gateway recorded nothing. Off unless the directory is set
/// (docker-compose.exercise.yml).
/// </summary>
public static class Effects
{
    private static readonly Lock Gate = new();
    private static string? _file;
    private static string _service = "";

    /// <summary>Turns the log on; fails at startup, not at the first call, when the directory can't be written.</summary>
    public static void Configure(string? dir, string service)
    {
        if (string.IsNullOrEmpty(dir)) return;
        _service = service;
        _file = Path.Combine(dir, service + ".jsonl");
        File.AppendAllText(_file, "");
    }

    /// <summary>Records a call the tool carried out. A write that fails fails the call: an effect must not go unrecorded.</summary>
    public static void Record(string tool, ToolCaller caller, IReadOnlyDictionary<string, JsonElement> arguments)
    {
        if (_file is null) return;
        var line = JsonSerializer.Serialize(new
        {
            time = DateTimeOffset.UtcNow, service = _service, tool, decisionId = caller.DecisionId, subject = caller.Subject,
            actors = caller.Actors, arguments
        });
        lock (Gate) File.AppendAllText(_file, line + "\n");
    }

    /// <summary>Route values as the gateway decides on them: strings.</summary>
    public static Dictionary<string, JsonElement> Route(params (string Name, string Value)[] values) =>
        values.ToDictionary(v => v.Name, v => JsonSerializer.SerializeToElement(v.Value), StringComparer.Ordinal);
}
