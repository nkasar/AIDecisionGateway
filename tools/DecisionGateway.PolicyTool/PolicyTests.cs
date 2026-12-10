using System.Text.Json;
using System.Text.Json.Nodes;
using DecisionGateway.Abstractions;
using DecisionGateway.Policy;

namespace DecisionGateway.PolicyTool;

/// <summary>
/// Policy unit tests: JSON files of cases, each an agent, a tool and a context (overriding the file's defaults; a
/// null attribute removes it) with the expected answer: allow, deny or approval, and optionally the policies behind it
/// and the shadow policies that would deny.
/// </summary>
internal static class PolicyTests
{
    public sealed record TestFile(JsonObject Defaults, TestCase[] Cases);

    public sealed record TestCase(string Name, JsonObject? Agent, JsonObject? Tool, JsonObject? Context, string Expect,
        string[]? Policies, string[]? WouldDeny);

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public static int Run(string dir, string? casesDir, TextWriter stdout, TextWriter stderr)
    {
        casesDir ??= Path.Combine(dir, "tests");
        var files = Directory.Exists(casesDir) ? Directory.GetFiles(casesDir, "*.json").Order(StringComparer.Ordinal).ToArray() : [];
        if (files.Length == 0) { stderr.WriteLine($"No test files in {casesDir}."); return 1; }

        using var wasm = new CedarWasm();
        var (set, load) = wasm.Load(PolicyBundle.FromDirectory(dir));
        if (set is null)
        {
            foreach (var e in load.Errors) stderr.WriteLine("error: " + e);
            return 1;
        }
        using (set)
        {
            int passed = 0, failed = 0;
            foreach (var file in files)
            {
                var tests = JsonSerializer.Deserialize<TestFile>(File.ReadAllText(file), Json)!;
                foreach (var c in tests.Cases)
                {
                    var failure = Check(set, tests.Defaults, c);
                    if (failure is null) { passed++; stdout.WriteLine($"  pass  {Path.GetFileName(file)}: {c.Name}"); }
                    else { failed++; stderr.WriteLine($"  FAIL  {Path.GetFileName(file)}: {c.Name}: {failure}"); }
                }
            }
            stdout.WriteLine($"{passed} passed, {failed} failed");
            return failed == 0 ? 0 : 1;
        }
    }

    internal static string? Check(CedarPolicySet set, JsonObject defaults, TestCase c)
    {
        var result = set.Evaluate(Request(defaults, c));
        var (answer, rules) = PolicyAnswers.Classify(result);
        if (result.Errors.Count > 0) return "evaluation error: " + string.Join("; ", result.Errors);
        if (answer != c.Expect) return $"expected {c.Expect}, got {answer} ({Ids(rules)})";
        if (c.Policies is { } want && Ids(rules) != Ids(want)) return $"expected policies [{Ids(want)}], got [{Ids(rules)}]";
        if (c.WouldDeny is { } shadow && Ids(result.WouldDeny) != Ids(shadow)) return $"expected would-deny [{Ids(shadow)}], got [{Ids(result.WouldDeny)}]";
        return null;
    }

    private static string Ids(IEnumerable<PolicyRule> rules) => Ids(rules.Select(r => r.Id));
    private static string Ids(IEnumerable<string> ids) => string.Join(",", ids.Order(StringComparer.Ordinal));

    internal static PolicyRequest Request(JsonObject defaults, TestCase c)
    {
        var agent = Merge(defaults["agent"] as JsonObject, c.Agent);
        var tool = Merge(defaults["tool"] as JsonObject, c.Tool);
        var context = Merge(defaults["context"] as JsonObject, c.Context);
        return new PolicyRequest(Entity("Agent", agent), PolicyRequest.InvokeAction, Entity("Tool", tool), context);
    }

    private static PolicyEntity Entity(string type, JsonObject attrs)
    {
        var id = attrs["id"]?.GetValue<string>() ?? throw new InvalidDataException($"{type} needs an id.");
        attrs.Remove("id");
        return new PolicyEntity(type, id, attrs);
    }

    private static JsonObject Merge(JsonObject? baseline, JsonObject? overrides)
    {
        var merged = baseline?.DeepClone().AsObject() ?? [];
        foreach (var (k, v) in overrides ?? [])
        {
            if (v is null) merged.Remove(k);
            else merged[k] = v.DeepClone();
        }
        return merged;
    }
}
