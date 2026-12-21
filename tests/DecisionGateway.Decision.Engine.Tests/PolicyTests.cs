using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Nodes;
using DecisionGateway.Abstractions;
using DecisionGateway.Decision.Api;
using DecisionGateway.Decision.Fga;
using DecisionGateway.Infrastructure.Registry;
using DecisionGateway.Registry.Client;
using Json.Schema;
using Microsoft.Extensions.Caching.Hybrid;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using static DecisionGateway.Decision.Engine.Tests.TestHarness;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>The policy files as shipped: schema, cross-file consistency, and the rules for who owns which tuples.</summary>
[Trait("Category", "Policy")]
public sealed class PolicyTests
{
    private static string Policy(params string[] parts) => File.ReadAllText(Path.Combine([AppContext.BaseDirectory, "policies", .. parts]));
    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, JsonSchema> Schemas = new();

    private static List<string> SchemaErrors(string schemaFile, string json)
    {
        // JsonSchema.Net registers schemas globally by $id, so each one is parsed only once per test run.
        var schema = Schemas.GetOrAdd(schemaFile, f => JsonSchema.FromText(Policy("schemas", f)));
        var result = schema.Evaluate(JsonDocument.Parse(json).RootElement, new EvaluationOptions { OutputFormat = OutputFormat.List });
        return result.IsValid ? [] : (result.Details ?? [])
            .Where(d => d.Errors is { Count: > 0 })
            .SelectMany(d => d.Errors!.Select(e => $"{d.InstanceLocation}: {e.Value}"))
            .ToList();
    }

    [Theory]
    [InlineData("agents.schema.json", "agents.json")]
    [InlineData("tools.schema.json", "tools.json")]
    [InlineData("domains.schema.json", "domains.json")]
    [InlineData("agents.schema.json", "fabrikam/agents.json")]   // P3.9: the second tenant
    [InlineData("tools.schema.json", "fabrikam/tools.json")]
    public void Shipped_manifests_match_their_schema(string schema, string manifest)
    {
        Assert.Empty(SchemaErrors(schema, Policy("manifests", manifest)));
    }

    [Fact]
    public void Schema_catches_typos_and_bad_values()
    {
        var tools = JsonNode.Parse(Policy("manifests", "tools.json"))!.AsArray();
        tools[0]!["riskTeir"] = 2;                                         // misspelled field
        tools[1]!["riskTier"] = 7;                                         // out of range
        tools[5]!["mcp"]!["pin"] = "md5:abc";                              // not a sha256 pin
        var errors = SchemaErrors("tools.schema.json", tools.ToJsonString());
        Assert.Contains(errors, e => e.StartsWith("/0"));
        Assert.Contains(errors, e => e.StartsWith("/1"));
        Assert.Contains(errors, e => e.StartsWith("/5"));
    }

    internal static (List<AgentDescriptor> Agents, List<ToolDescriptor> Tools) Manifests() =>
        (JsonSerializer.Deserialize<List<AgentDescriptor>>(Policy("manifests", "agents.json"), Web)!,
         JsonSerializer.Deserialize<List<ToolDescriptor>>(Policy("manifests", "tools.json"), Web)!);

    [Fact]
    public void Shipped_policy_files_are_consistent()
    {
        var (agents, tools) = Manifests();
        Assert.Empty(ManifestValidator.Validate(agents, tools, Policy("fga", "model.json"), Policy("fga", "tuples.json")));
    }

    [Fact]
    public void Validator_catches_cross_file_mistakes()
    {
        var (agents, tools) = Manifests();
        agents[2] = agents[2] with { Tools = ["kb.search", "payments.pay", "crm.lookup"] }; // report-bot: tier 1
        tools[1] = tools[1] with { Resource = tools[1].Resource! with { Relation = "can_frobnicate" } };
        tools[2] = tools[2] with { Http = tools[2].Http! with { Path = "/queues/{queueName}/tickets" } };
        var tuples = """
            [ { "user": "agent:report-bot", "relation": "allowed_agent", "object": "tool:kb.search" },
              { "user": "user:alice", "relation": "member", "object": "group:finance" },
              { "user": "user:bob", "relation": "allowed_user", "object": "tool:db.drop" } ]
            """;

        var errors = ManifestValidator.Validate(agents, tools, Policy("fga", "model.json"), tuples);

        Assert.Contains(errors, e => e.Contains("'crm.lookup' is not in the tool registry"));
        Assert.Contains(errors, e => e.Contains("'payments.pay' is tier 3 but the agent is tier 1"));
        Assert.Contains(errors, e => e.Contains("'can_frobnicate' is not defined"));
        Assert.Contains(errors, e => e.Contains("'{queueName}' is not a declared argument"));
        Assert.Contains(errors, e => e.Contains("agent grants come from the agent manifests"));
        Assert.Contains(errors, e => e.Contains("comes from the identity provider"));
        Assert.Contains(errors, e => e.Contains("'db.drop' is not in the tool registry"));
    }

    [Fact]
    public void Grant_sync_adds_listed_grants_and_revokes_everything_else()
    {
        var (agents, _) = Manifests();
        agents[1] = agents[1] with { Status = LifecycleStatus.Suspended }; // support-copilot loses all grants
        var desired = GrantSync.Desired(agents);
        Assert.DoesNotContain(desired, g => g.Agent == "support-copilot");

        var current = new HashSet<GrantSync.Grant>
        {
            new("invoice-assistant", "invoices.get"),   // keep
            new("support-copilot", "kb.search"),        // suspended agent: revoke
            new("report-bot", "payments.pay")           // granted by hand, not in the manifest: revoke
        };
        var (add, remove) = GrantSync.Diff(desired, current);

        Assert.Contains(new GrantSync.Grant("invoice-assistant", "payments.pay"), add);
        Assert.DoesNotContain(new GrantSync.Grant("invoice-assistant", "invoices.get"), add);
        Assert.Equal([new("report-bot", "payments.pay"), new("support-copilot", "kb.search")], remove);
    }
}

public sealed class GroupContextTests
{
    [Fact]
    public void Token_groups_become_contextual_membership_on_user_checks_only()
    {
        var p = Delegated("alice", "invoice-assistant", "invoices.read") with { Groups = ["finance"] };
        var ctx = new DecisionContext
        {
            Request = Call("invoices.get", new { invoiceId = "INV-42" }), Principal = p, Now = DateTimeOffset.UtcNow,
            Tool = LoadRegistry().GetToolAsync("invoices.get").Result, ResourceObject = "invoice:INV-42"
        };
        var checks = RelationshipStage.BuildChecks(ctx);

        var membership = new FgaTuple("user:alice", "member", "group:finance");
        Assert.Equal([membership], checks.Single(c => c.Relation == "allowed_user").ContextualTuples!);
        Assert.Equal([membership], checks.Single(c => c.Relation == "can_read").ContextualTuples!);
        Assert.Null(checks.Single(c => c.Relation == "allowed_agent").ContextualTuples);
        Assert.Null(checks.Single(c => c.Relation == "delegator").ContextualTuples);
    }

    [Fact]
    public void Group_claims_that_could_smuggle_fga_syntax_are_dropped_and_the_count_is_capped()
    {
        var claims = new List<Claim> { new("groups", "finance"), new("groups", "support#member"), new("groups", "x:y"), new("groups", "") };
        claims.AddRange(Enumerable.Range(0, 30).Select(i => new Claim("groups", $"g{i:00}")));
        var groups = PrincipalFactory.GroupsOf(new ClaimsPrincipal(new ClaimsIdentity(claims, "test")));

        Assert.DoesNotContain("support#member", groups);
        Assert.DoesNotContain("x:y", groups);
        Assert.Equal(GatewayPrincipal.MaxGroups, groups.Count);
    }

    [Fact]
    public async Task Cached_results_are_never_shared_between_different_group_sets()
    {
        var services = new ServiceCollection();
        services.AddHybridCache();
        var cache = services.BuildServiceProvider().GetRequiredService<HybridCache>();
        var fake = new FakeFga();
        var state = new FgaState();
        state.Set("s", "m");
        var caching = new CachingFgaAuthorizer(fake, cache, state, Options.Create(new OpenFgaOptions { CacheSeconds = 60 }));
        var ct = TestContext.Current.CancellationToken;

        FgaCheck Check(string group) => new("user:alice", "allowed_user", "tool:invoices.get", Cacheable: true,
            ContextualTuples: [new FgaTuple("user:alice", "member", $"group:{group}")]);

        await caching.CheckAsync([Check("finance")], FgaConsistency.MinimizeLatency, ct);
        var sameGroups = await caching.CheckAsync([Check("finance")], FgaConsistency.MinimizeLatency, ct);
        var otherGroups = await caching.CheckAsync([Check("support")], FgaConsistency.MinimizeLatency, ct);

        Assert.True(sameGroups[0].FromCache);
        Assert.False(otherGroups[0].FromCache);
    }
}
