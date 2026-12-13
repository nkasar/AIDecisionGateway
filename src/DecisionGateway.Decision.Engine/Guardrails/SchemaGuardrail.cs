using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DecisionGateway.Abstractions;
using Json.Schema;

namespace DecisionGateway.Decision.Engine.Guardrails;

/// <summary>
/// Checks the arguments against a JSON Schema the tool declares (P3.1), in its manifest:
/// <c>{ "provider": "schema", "settings": { "schema": { ... } } }</c>. With no <c>arguments</c> listed, the schema
/// describes the whole arguments object, so <c>required</c> and <c>additionalProperties</c> apply; with some listed,
/// it describes an object holding just those. A call that doesn't match is blocked.
/// </summary>
public sealed class SchemaGuardrail : IGuardrailProvider
{
    public string Name => GuardrailProviders.Schema;
    public string Version => "1.0.0";
    public GuardrailPhase Phases => GuardrailPhase.Input;

    /// <summary>Findings past this many are dropped: one bad call shouldn't fill the audit.</summary>
    private const int MaxFindings = 10;

    private const int MaxCached = 1000;
    private static readonly ConcurrentDictionary<string, JsonSchema> Cache = new(StringComparer.Ordinal);

    private static readonly EvaluationOptions Evaluation = new() { OutputFormat = OutputFormat.List };

    /// <summary>
    /// The first schema a process builds and evaluates takes about half a second (JIT, the library's own start-up);
    /// later ones, new schemas included, take under a millisecond. Pay that once here, not inside a call's 150 ms.
    /// </summary>
    static SchemaGuardrail()
    {
        const string warm = """
            { "$defs": { "id": { "type": "string", "pattern": "^[a-z]+$" } },
              "type": "object", "required": ["a"], "additionalProperties": false,
              "properties": {
                "a": { "type": "string", "minLength": 1, "maxLength": 9, "format": "email" },
                "b": { "type": "integer", "minimum": 0, "maximum": 9 }, "c": { "enum": ["x", "y"] }, "d": { "const": 1 },
                "e": { "type": "array", "items": { "$ref": "#/$defs/id" }, "maxItems": 3 },
                "f": { "anyOf": [ { "type": "number" }, { "type": "null" } ] } } }
            """;
        var schema = Compile(JsonDocument.Parse(warm).RootElement);
        foreach (var instance in new[] { """{ "a": "x@y.z", "b": 1, "e": ["ab"] }""", """{ "b": -1, "c": "z", "e": [1], "f": "s", "g": 0 }""" })
            schema.Evaluate(JsonDocument.Parse(instance).RootElement, Evaluation);
        Cache.Clear();
    }

    public ValueTask<GuardrailResult> EvaluateAsync(GuardrailInput input, CancellationToken ct)
    {
        if (input.Use.Settings is not { ValueKind: JsonValueKind.Object } settings || !settings.TryGetProperty("schema", out var schemaJson))
            throw new InvalidOperationException($"Tool {input.Tool}: the schema guardrail has no settings.schema.");

        var schema = Compile(schemaJson);
        var instance = JsonSerializer.SerializeToElement(input.Content);
        var result = schema.Evaluate(instance, Evaluation);
        if (result.IsValid) return ValueTask.FromResult(GuardrailResult.Pass);

        var findings = (result.Details ?? [])
            .Where(d => d.Errors is { Count: > 0 })
            .SelectMany(d => d.Errors!.Select(e => new GuardrailFinding("schema." + (e.Key is "" ? "notAllowed" : e.Key), d.InstanceLocation.ToString(), Detail: e.Value)))
            .DistinctBy(f => (f.Kind, f.Location))
            .Take(MaxFindings)
            .ToList();
        if (findings.Count == 0) findings.Add(new GuardrailFinding("schema.invalid", ""));
        return ValueTask.FromResult(new GuardrailResult(GuardrailVerdict.Block, 1.0, findings, []));
    }

    /// <summary>
    /// Compiles a schema in a registry of its own, so its <c>$id</c> can't clash with another tool's (JsonSchema.Net
    /// keeps a global registry by <c>$id</c>). Throws when the schema is invalid. Compiled schemas are kept by content.
    /// </summary>
    public static JsonSchema Compile(JsonElement schemaJson)
    {
        var text = schemaJson.GetRawText();
        var key = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
        if (Cache.TryGetValue(key, out var cached)) return cached;

        var options = new BuildOptions { SchemaRegistry = new SchemaRegistry() };
        var schema = JsonSchema.Build(schemaJson, options, new Uri($"https://decision-gateway.local/guardrails/schema/{key}"));
        if (Cache.Count >= MaxCached) Cache.Clear(); // manifests change rarely; this only bounds memory if they churn
        Cache[key] = schema;
        return schema;
    }
}
