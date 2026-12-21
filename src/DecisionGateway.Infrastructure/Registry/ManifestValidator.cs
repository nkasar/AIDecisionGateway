using System.Text.Json;
using System.Text.RegularExpressions;
using DecisionGateway.Abstractions;

namespace DecisionGateway.Infrastructure.Registry;

/// <summary>
/// Cross-file checks on the policy files that a JSON Schema can't express: grants point at real tools,
/// FGA relations exist in the model, routes only use known arguments, seed tuples stay out of the slices
/// other sources own. Run in CI (tests) and by the PDP at startup, which refuses to start on any error.
/// </summary>
public static partial class ManifestValidator
{
    public static IReadOnlyList<string> Validate(
        IReadOnlyList<AgentDescriptor> agents, IReadOnlyList<ToolDescriptor> tools, string modelJson, string? tuplesJson = null)
    {
        var errors = new List<string>();
        var model = ReadModel(modelJson);
        var toolById = new Dictionary<string, ToolDescriptor>(StringComparer.Ordinal);

        foreach (var dup in tools.GroupBy(t => t.Id).Where(g => g.Count() > 1)) errors.Add($"tools: id '{dup.Key}' appears {dup.Count()} times.");
        foreach (var t in tools) toolById.TryAdd(t.Id, t);
        foreach (var dup in agents.GroupBy(a => a.Id).Where(g => g.Count() > 1)) errors.Add($"agents: id '{dup.Key}' appears {dup.Count()} times.");

        foreach (var a in agents)
        {
            foreach (var toolId in a.Tools)
            {
                if (!toolById.TryGetValue(toolId, out var tool)) { errors.Add($"agent '{a.Id}': granted tool '{toolId}' is not in the tool registry."); continue; }
                if (tool.RiskTier > a.RiskTier)
                    errors.Add($"agent '{a.Id}': granted tool '{toolId}' is tier {tool.RiskTier} but the agent is tier {a.RiskTier}; the grant could never be used.");
            }
            foreach (var dup in a.Tools.GroupBy(t => t).Where(g => g.Count() > 1)) errors.Add($"agent '{a.Id}': tool '{dup.Key}' is granted twice.");

            // P3.5: delegation rules name agents of the same manifests, never the agent itself.
            foreach (var d in a.DelegatesTo)
            {
                if (d == a.Id) errors.Add($"agent '{a.Id}': delegatesTo names the agent itself.");
                else if (!agents.Any(x => x.Id == d)) errors.Add($"agent '{a.Id}': delegatesTo names '{d}', which is not in the agent registry.");
            }
            foreach (var dup in a.DelegatesTo.GroupBy(d => d).Where(g => g.Count() > 1)) errors.Add($"agent '{a.Id}': delegatesTo names '{dup.Key}' twice.");
            if (a.A2a is { } a2a)
            {
                if (!ServerPattern().IsMatch(a2a.Server)) errors.Add($"agent '{a.Id}': a2a server must match ^[a-z][a-z0-9-]*$.");
                if (a2a.Pin is not null && !PinPattern().IsMatch(a2a.Pin)) errors.Add($"agent '{a.Id}': a2a pin must be sha256:<64 hex>.");
            }
            if (a.MaxDelegationDepth is < 0 or > GatewayPrincipal.MaxActors - 1)
                errors.Add($"agent '{a.Id}': maxDelegationDepth must be 0 to {GatewayPrincipal.MaxActors - 1}.");
        }

        var mcpAudiences = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var t in tools)
        {
            var known = new HashSet<string>(t.RequiredArguments, StringComparer.Ordinal);
            foreach (var r in t.ArgumentRules) known.Add(r.Argument);

            if (t.Resource is { } res)
            {
                known.Add(res.IdArgument);
                if (!model.TryGetValue(res.Type, out var relations)) errors.Add($"tool '{t.Id}': resource type '{res.Type}' is not in the FGA model.");
                else if (!relations.Contains(res.Relation)) errors.Add($"tool '{t.Id}': relation '{res.Relation}' is not defined on FGA type '{res.Type}'.");
                foreach (var arg in res.ConditionArguments.Values) known.Add(arg);
            }

            foreach (var r in t.ArgumentRules.Where(r => r.MaxTotal is not null || r.TotalHours is not null))
            {
                if (r.Type != "number" || r.MaxTotal is not > 0 || r.EffectiveTotalHours is < 1 or > 720)
                    errors.Add($"tool '{t.Id}': rule on '{r.Argument}' needs type number, a maxTotal above 0 and totalHours from 1 to 720.");
                // Left out, it would not be counted, and the tool might then use a default.
                if (!t.RequiredArguments.Contains(r.Argument)) errors.Add($"tool '{t.Id}': '{r.Argument}' has a maxTotal, so it must be in requiredArguments.");
            }

            foreach (var r in t.ArgumentRules)
                if (r.Min is { } min && r.Max is { } max && min > max) errors.Add($"tool '{t.Id}': rule on '{r.Argument}' has min {min} > max {max}.");

            if (t.Http is { } http)
            {
                foreach (Match m in RouteParameter().Matches(http.Path))
                    if (!known.Contains(m.Groups[1].Value))
                        errors.Add($"tool '{t.Id}': http path parameter '{{{m.Groups[1].Value}}}' is not a declared argument (requiredArguments, resource.idArgument or an argument rule).");
            }

            if (t.Mcp is { } mcp)
            {
                if (mcpAudiences.TryGetValue(mcp.Server, out var aud) && aud != mcp.Audience)
                    errors.Add($"tool '{t.Id}': MCP server '{mcp.Server}' already uses audience '{aud}', not '{mcp.Audience}'.");
                mcpAudiences.TryAdd(mcp.Server, mcp.Audience);
                if (mcp.Pin is not null && !PinPattern().IsMatch(mcp.Pin)) errors.Add($"tool '{t.Id}': MCP pin must be sha256:<64 hex>.");
            }
        }

        if (tuplesJson is not null) ValidateTuples(tuplesJson, model, toolById, agents, errors);
        return errors;
    }

    private static void ValidateTuples(string json, IReadOnlyDictionary<string, HashSet<string>> model,
        IReadOnlyDictionary<string, ToolDescriptor> tools, IReadOnlyList<AgentDescriptor> agents, List<string> errors)
    {
        using var doc = JsonDocument.Parse(json);
        var agentIds = agents.Select(a => a.Id).ToHashSet(StringComparer.Ordinal);
        foreach (var t in doc.RootElement.EnumerateArray())
        {
            var user = t.GetProperty("user").GetString()!;
            var relation = t.GetProperty("relation").GetString()!;
            var obj = t.GetProperty("object").GetString()!;
            var label = $"tuple '{user} {relation} {obj}'";
            var type = obj.Split(':')[0];
            var id = obj[(obj.IndexOf(':') + 1)..];

            if (relation == "allowed_agent") errors.Add($"{label}: agent grants come from the agent manifests (tools), not seed tuples.");
            if (relation == "can_delegate_to") errors.Add($"{label}: delegation rules come from the agent manifests (delegatesTo), not seed tuples.");
            if (relation == "member" && user.StartsWith("user:", StringComparison.Ordinal))
                errors.Add($"{label}: user group membership comes from the identity provider token, not seed tuples.");
            if (!model.TryGetValue(type, out var relations)) errors.Add($"{label}: type '{type}' is not in the FGA model.");
            else if (!relations.Contains(relation)) errors.Add($"{label}: relation '{relation}' is not defined on '{type}'.");
            if (type == "tool" && !tools.ContainsKey(id)) errors.Add($"{label}: tool '{id}' is not in the tool registry.");
            if (type == "agent" && !agentIds.Contains(id)) errors.Add($"{label}: agent '{id}' is not in the agent registry.");
        }
    }

    /// <summary>FGA type name to its relation names, from OpenFGA's JSON model.</summary>
    private static Dictionary<string, HashSet<string>> ReadModel(string modelJson)
    {
        using var doc = JsonDocument.Parse(modelJson);
        var types = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        foreach (var td in doc.RootElement.GetProperty("type_definitions").EnumerateArray())
        {
            var relations = new HashSet<string>(StringComparer.Ordinal);
            if (td.TryGetProperty("relations", out var r) && r.ValueKind == JsonValueKind.Object)
                foreach (var p in r.EnumerateObject()) relations.Add(p.Name);
            types[td.GetProperty("type").GetString()!] = relations;
        }
        return types;
    }

    [GeneratedRegex(@"\{([A-Za-z0-9_]+)\}")]
    private static partial Regex RouteParameter();

    [GeneratedRegex("^sha256:[0-9a-f]{64}$")]
    private static partial Regex PinPattern();

    [GeneratedRegex("^[a-z][a-z0-9-]*$")]
    private static partial Regex ServerPattern();
}
