using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

namespace DecisionGateway.Registry.Tests;

/// <summary>The registry API end to end against PostgreSQL. One class, so tests run one at a time on the shared database.</summary>
[Trait("Category", "Integration")]
public sealed class RegistryApiTests(RegistryHost host)
{
    private static readonly string[] Editor = ["registry.editor"], Approver = ["registry.editor", "registry.approver"];
    private HttpClient Alice => host.User("alice", Approver);
    private HttpClient Bob => host.User("bob", Approver);
    private CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Snapshot_is_seeded_from_the_manifests_and_supports_etags()
    {
        var svc = host.Service();
        var resp = await svc.GetAsync("/v1/snapshot", Ct);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var snap = await Json(resp);
        var invoice = Find(snap.GetProperty("agents"), "invoice-assistant");
        Assert.Equal("Approved", invoice.GetProperty("status").GetString());
        Assert.Equal(["email.send", "invoices.get", "mail.read", "payments.pay"], invoice.GetProperty("tools").EnumerateArray().Select(t => t.GetString()!));
        Assert.Equal("Shadow", Find(snap.GetProperty("tools"), "analytics.query").GetProperty("enforcement").GetString());

        using var again = new HttpRequestMessage(HttpMethod.Get, "/v1/snapshot");
        again.Headers.TryAddWithoutValidation("If-None-Match", resp.Headers.ETag!.Tag);
        Assert.Equal(HttpStatusCode.NotModified, (await svc.SendAsync(again, Ct)).StatusCode);
    }

    [Fact]
    public async Task Callers_get_only_what_their_role_allows()
    {
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.Anonymous().GetAsync("/v1/agents", Ct)).StatusCode);
        var carol = host.User("carol", "registry.viewer");
        Assert.Equal(HttpStatusCode.OK, (await carol.GetAsync("/v1/agents", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await carol.PostAsJsonAsync("/v1/grants", new { agentId = "report-bot", toolId = "kb.search" }, Ct)).StatusCode);
        var dave = await host.User("dave").GetAsync("/v1/agents", Ct);
        Assert.True(dave.StatusCode == HttpStatusCode.Forbidden, $"dave: {(int)dave.StatusCode} {dave.Headers.WwwAuthenticate}"); // signed in, no registry role
        // Writes accept only people's (Keycloak) tokens: a service token is not even a valid credential there.
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.Service().PostAsJsonAsync("/v1/grants", new { agentId = "report-bot", toolId = "kb.search" }, Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.Service("other").GetAsync("/v1/snapshot", Ct)).StatusCode);
        var editor = host.User("erin", Editor);
        Assert.Equal(HttpStatusCode.Forbidden, (await editor.PostAsync("/v1/agents/report-bot:suspend", null, Ct)).StatusCode);
    }

    [Fact]
    public async Task A_snapshot_request_can_wait_for_the_next_change()
    {
        // P3.7: long polling. Nothing changes: 304 after the wait. A change: the waiting request answers at once.
        var svc = host.Service();
        using var first = await svc.GetAsync("/v1/snapshot", Ct);
        var etag = first.Headers.ETag!.Tag;
        Assert.True(first.Headers.Contains("Registry-Wait"));

        using (var idle = new HttpRequestMessage(HttpMethod.Get, "/v1/snapshot?wait=1"))
        {
            idle.Headers.TryAddWithoutValidation("If-None-Match", etag);
            var sw = System.Diagnostics.Stopwatch.StartNew();
            using var resp = await svc.SendAsync(idle, Ct);
            Assert.Equal(HttpStatusCode.NotModified, resp.StatusCode);
            Assert.InRange(sw.Elapsed.TotalSeconds, 0.8, 5);
        }

        using var waiting = new HttpRequestMessage(HttpMethod.Get, "/v1/snapshot?wait=20");
        waiting.Headers.TryAddWithoutValidation("If-None-Match", etag);
        var watch = System.Diagnostics.Stopwatch.StartNew();
        var pending = svc.SendAsync(waiting, Ct);
        await Task.Delay(300, Ct);
        Assert.False(pending.IsCompleted);
        Assert.Equal("Suspended", await Status(await Bob.PostAsJsonAsync("/v1/agents/report-bot:suspend", new { reason = "long-poll test" }, Ct)));
        using (var changed = await pending)
        {
            Assert.Equal(HttpStatusCode.OK, changed.StatusCode);
            Assert.NotEqual(etag, changed.Headers.ETag!.Tag);
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(10), $"answered after {watch.Elapsed}");
        }
        Assert.Equal("Approved", await Status(await Bob.PostAsJsonAsync("/v1/agents/report-bot:reactivate", new { reason = "long-poll test done" }, Ct)));
    }

    [Fact]
    public async Task Access_is_requested_approved_by_someone_else_and_revoked()
    {
        var request = await Bob.PostAsJsonAsync("/v1/grants", new { agentId = "support-copilot", toolId = "analytics.query", reason = "weekly report" }, Ct);
        Assert.Equal(HttpStatusCode.Created, request.StatusCode);
        var grant = await Json(request);
        Assert.Equal("Requested", grant.GetProperty("status").GetString());
        var id = grant.GetProperty("id").GetString();

        Assert.Equal(HttpStatusCode.Conflict, (await Alice.PostAsJsonAsync("/v1/grants", new { agentId = "support-copilot", toolId = "analytics.query" }, Ct)).StatusCode);
        var own = await Bob.PostAsync($"/v1/grants/{id}:approve", null, Ct);
        Assert.Equal(HttpStatusCode.Forbidden, own.StatusCode);
        Assert.Equal("FOUR_EYES", (await Json(own)).GetProperty("code").GetString());

        var approved = await Alice.PostAsJsonAsync($"/v1/grants/{id}:approve", new { reason = "ok" }, Ct);
        Assert.Equal(HttpStatusCode.OK, approved.StatusCode);
        Assert.Contains("analytics.query", await ToolsOf("support-copilot"));

        Assert.Equal(HttpStatusCode.OK, (await Bob.PostAsync($"/v1/grants/{id}:revoke", null, Ct)).StatusCode);
        Assert.DoesNotContain("analytics.query", await ToolsOf("support-copilot"));
    }

    [Fact]
    public async Task The_requester_may_withdraw_their_own_request()
    {
        var request = await Bob.PostAsJsonAsync("/v1/grants", new { agentId = "invoice-assistant", toolId = "kb.search", reason = "try" }, Ct);
        Assert.Equal(HttpStatusCode.Created, request.StatusCode);
        var id = (await Json(request)).GetProperty("id").GetString();

        var rejected = await Bob.PostAsJsonAsync($"/v1/grants/{id}:reject", new { reason = "not needed" }, Ct);
        Assert.Equal(HttpStatusCode.OK, rejected.StatusCode);
        Assert.Equal("Rejected", (await Json(rejected)).GetProperty("status").GetString());
    }

    [Fact]
    public async Task Agent_lifecycle_with_versioning_and_review_of_expanding_edits()
    {
        var created = await Alice.PostAsJsonAsync("/v1/agents", new { id = "test-agent", description = "t", owner = "group:qa", autonomy = "Delegated", riskTier = 1 }, Ct);
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        Assert.Equal("Draft", (await Json(created)).GetProperty("status").GetString());

        Assert.Equal(HttpStatusCode.Forbidden, (await Alice.PostAsync("/v1/agents/test-agent:approve", null, Ct)).StatusCode); // author
        Assert.Equal("Approved", await Status(await Bob.PostAsync("/v1/agents/test-agent:approve", null, Ct)));

        // Wording change: new version, still approved.
        var v2 = await Put(Alice, "/v1/agents/test-agent", new { description = "clearer", owner = "group:qa", autonomy = "Delegated", riskTier = 1 }, ifMatch: 1);
        Assert.Equal(2, (await Json(v2)).GetProperty("version").GetInt32());
        Assert.Equal("Approved", await Status(v2));

        // Stale If-Match.
        Assert.Equal(HttpStatusCode.PreconditionFailed, (await Put(Alice, "/v1/agents/test-agent", new { description = "x", owner = "group:qa", autonomy = "Delegated", riskTier = 1 }, ifMatch: 1)).StatusCode);

        // Higher tier widens access: back to review until someone else approves.
        var v3 = await Put(Alice, "/v1/agents/test-agent", new { description = "clearer", owner = "group:qa", autonomy = "Delegated", riskTier = 2 }, ifMatch: 2);
        Assert.Equal("PendingReview", await Status(v3));
        Assert.Equal("PendingReview", Find((await Json(await host.Service().GetAsync("/v1/snapshot", Ct))).GetProperty("agents"), "test-agent").GetProperty("status").GetString());
        Assert.Equal("Approved", await Status(await Bob.PostAsync("/v1/agents/test-agent:approve", null, Ct)));

        Assert.Equal("Suspended", await Status(await Bob.PostAsJsonAsync("/v1/agents/test-agent:suspend", new { reason = "incident 42" }, Ct)));
        Assert.Equal(HttpStatusCode.Conflict, (await Bob.PostAsync("/v1/agents/test-agent:suspend", null, Ct)).StatusCode);
        Assert.Equal("Approved", await Status(await Alice.PostAsync("/v1/agents/test-agent:reactivate", null, Ct)));
        Assert.Equal("Retired", await Status(await Alice.PostAsync("/v1/agents/test-agent:retire", null, Ct)));
        Assert.Equal(HttpStatusCode.Conflict, (await Put(Alice, "/v1/agents/test-agent", new { description = "x", owner = "group:qa", autonomy = "Delegated", riskTier = 1 })).StatusCode);

        var versions = await Json(await Alice.GetAsync("/v1/agents/test-agent/versions", Ct));
        Assert.Equal(3, versions.GetArrayLength());

        // Agent limits are stored, shown and published in the snapshot.
        var limited = await Alice.PostAsJsonAsync("/v1/agents", new { id = "limited-agent", description = "t", owner = "group:qa", autonomy = "Delegated", riskTier = 1,
            limits = new { costPerRunUsd = 0.5, maxCallsPerRun = 20 } }, Ct);
        Assert.Equal(20, (await Json(limited)).GetProperty("limits").GetProperty("maxCallsPerRun").GetInt32());
        Assert.Equal(HttpStatusCode.BadRequest, (await Alice.PostAsJsonAsync("/v1/agents", new { id = "bad-limits", description = "t", owner = "group:qa", autonomy = "Delegated", riskTier = 1,
            limits = new { maxCallsPerRun = -1 } }, Ct)).StatusCode);
        Assert.Equal(0.5m, Find((await Json(await host.Service().GetAsync("/v1/snapshot", Ct))).GetProperty("agents"), "limited-agent")
            .GetProperty("limits").GetProperty("costPerRunUsd").GetDecimal());
        Assert.Equal("user:bob", versions[0].GetProperty("approvedBy").GetString());
        var events = await Json(await Alice.GetAsync("/v1/events?entityType=agent&entityId=test-agent", Ct));
        Assert.Contains(events.EnumerateArray(), e => e.GetProperty("action").GetString() == "agent.suspend" && e.GetProperty("reason").GetString() == "incident 42");
    }

    [Fact]
    public async Task The_siem_export_reads_the_change_log_oldest_first_from_a_revision()
    {
        Assert.Equal(HttpStatusCode.Created, (await Alice.PostAsJsonAsync("/v1/tools", Tool("test.siem", 0), Ct)).StatusCode);
        var svc = host.Service(); // registry.read, as the SIEM exporter has
        var all = (await Json(await svc.GetAsync("/v1/events?order=asc&limit=1000", Ct))).EnumerateArray().Select(e => e.GetProperty("revision").GetInt64()).ToList();
        Assert.True(all.Count >= 2);
        Assert.Equal(all.Order(), all);
        var rest = (await Json(await svc.GetAsync($"/v1/events?order=asc&after={all[0]}&limit=1000", Ct))).EnumerateArray().Select(e => e.GetProperty("revision").GetInt64());
        Assert.Equal(all.Skip(1), rest);
    }

    [Fact]
    public async Task Tool_enforcement_can_be_tightened_freely_but_relaxing_needs_review()
    {
        var tool = Tool("test.enforce", 0);
        Assert.Equal(HttpStatusCode.Created, (await Alice.PostAsJsonAsync("/v1/tools", tool, Ct)).StatusCode);
        Assert.Equal("Approved", await Status(await Bob.PostAsync("/v1/tools/test.enforce:approve", null, Ct)));

        Assert.Equal("PendingReview", await Status(await Put(Alice, "/v1/tools/test.enforce", tool with { Enforcement = "Shadow" })));
        Assert.Equal("Approved", await Status(await Bob.PostAsync("/v1/tools/test.enforce:approve", null, Ct)));
        Assert.Equal("Approved", await Status(await Put(Alice, "/v1/tools/test.enforce", tool with { Enforcement = "Enforce" })));
    }

    [Fact]
    public async Task Guardrails_are_checked_and_removing_one_needs_review()
    {
        var secrets = new { input = new object[] { new { provider = "secrets" } } };
        var tool = Tool("test.guarded", 2) with { Guardrails = secrets };
        Assert.Equal(HttpStatusCode.Created, (await Alice.PostAsJsonAsync("/v1/tools", tool, Ct)).StatusCode);
        Assert.Equal("Approved", await Status(await Bob.PostAsync("/v1/tools/test.guarded:approve", null, Ct)));

        // Refused: a provider the gateway doesn't have, a schema that doesn't compile, the schema provider without one.
        foreach (var bad in new object[]
        {
            new { input = new object[] { new { provider = "toxicity" } } },
            new { input = new object[] { new { provider = "schema", settings = new { schema = new { type = 12 } } } } },
            new { input = new object[] { new { provider = "schema" } } },
            new { output = new object[] { new { provider = "egress" } } },
            new { output = new object[] { new { provider = "schema", settings = new { schema = new { type = 12 } } } } }
        })
        {
            var resp = await Put(Alice, "/v1/tools/test.guarded", tool with { Guardrails = bad });
            Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
            Assert.Equal("INVALID_GUARDRAILS", (await Json(resp)).GetProperty("code").GetString());
        }

        // Adding a check needs no review; taking one away does.
        var more = new { input = new object[] { new { provider = "secrets" }, new { provider = "schema", settings = new { schema = new { type = "object" } } } } };
        Assert.Equal("Approved", await Status(await Put(Alice, "/v1/tools/test.guarded", tool with { Guardrails = more })));
        Assert.Equal("PendingReview", await Status(await Put(Alice, "/v1/tools/test.guarded", tool with { Guardrails = secrets })));
    }

    [Fact]
    public async Task Domain_lists_are_seeded_applied_and_in_the_snapshot()
    {
        JsonElement List(JsonElement snapshot, string name) =>
            snapshot.GetProperty("domainLists").EnumerateArray().Single(l => l.GetProperty("name").GetString() == name);

        var snapshot = await Json(await host.Service().GetAsync("/v1/snapshot", Ct));
        Assert.Equal(["contoso.com"], List(snapshot, "internal").GetProperty("domains").EnumerateArray().Select(d => d.GetString()));

        // Apply normalises (lower case, no trailing dot), sorts and de-duplicates; a second apply changes nothing.
        var partners = new { domainLists = new[] { new { name = "partners", description = "test", domains = new[] { "Fabrikam.com.", "adatum.com", "fabrikam.com" } } } };
        Assert.Equal(1, (await Json(await Alice.PostAsJsonAsync("/v1/manifests:apply", partners, Ct))).GetProperty("created").GetInt32());
        Assert.Equal(1, (await Json(await Alice.PostAsJsonAsync("/v1/manifests:apply", partners, Ct))).GetProperty("unchanged").GetInt32());
        snapshot = await Json(await host.Service().GetAsync("/v1/snapshot", Ct));
        Assert.Equal(["adatum.com", "fabrikam.com"], List(snapshot, "partners").GetProperty("domains").EnumerateArray().Select(d => d.GetString()));
        var events = await Json(await Alice.GetAsync("/v1/events?entityType=domains&entityId=partners", Ct));
        Assert.Contains(events.EnumerateArray(), e => e.GetProperty("action").GetString() == "domains.applied.created");

        foreach (var bad in new[] { "not a domain", "ap@contoso.com", "https://contoso.com", "localhost" })
        {
            var resp = await Alice.PostAsJsonAsync("/v1/manifests:apply", new { domainLists = new[] { new { name = "bad", domains = new[] { bad } } } }, Ct);
            Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
            Assert.Equal("INVALID_DOMAIN_LIST", (await Json(resp)).GetProperty("code").GetString());
        }

        // A tool can only name lists the registry has.
        var egress = new { input = new object[] { new { provider = "egress", arguments = new[] { "to" }, settings = new { lists = new[] { "nowhere" } } } } };
        var refused = await Alice.PostAsJsonAsync("/v1/tools", Tool("test.egress", 2) with { Guardrails = egress }, Ct);
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Contains("nowhere", (await Json(refused)).GetProperty("detail").GetString());
        var ok = new { input = new object[] { new { provider = "egress", arguments = new[] { "to" }, settings = new { lists = new[] { "partners", "internal" } } } } };
        Assert.Equal(HttpStatusCode.Created, (await Alice.PostAsJsonAsync("/v1/tools", Tool("test.egress", 2) with { Guardrails = ok }, Ct)).StatusCode);
    }

    [Fact]
    public async Task A_change_that_breaks_the_registry_is_refused_whole()
    {
        var resp = await Put(Alice, "/v1/agents/invoice-assistant",
            new { description = "x", owner = "group:finance-engineering", autonomy = "Delegated", riskTier = 1 });
        Assert.Equal(HttpStatusCode.UnprocessableEntity, resp.StatusCode);
        var problem = await Json(resp);
        Assert.Contains(problem.GetProperty("errors").EnumerateArray(), e => e.GetString()!.Contains("payments.pay"));
        Assert.Equal(3, Find((await Json(await Alice.GetAsync("/v1/agents", Ct))), "invoice-assistant").GetProperty("riskTier").GetInt32());
    }

    [Fact]
    public async Task Retiring_a_tool_revokes_its_grants()
    {
        await Alice.PostAsJsonAsync("/v1/tools", Tool("test.retire", 0), Ct);
        await Bob.PostAsync("/v1/tools/test.retire:approve", null, Ct);
        var grant = await Json(await Alice.PostAsJsonAsync("/v1/grants", new { agentId = "report-bot", toolId = "test.retire" }, Ct));
        await Bob.PostAsync($"/v1/grants/{grant.GetProperty("id").GetString()}:approve", null, Ct);
        Assert.Contains("test.retire", await ToolsOf("report-bot"));

        Assert.Equal("Retired", await Status(await Bob.PostAsync("/v1/tools/test.retire:retire", null, Ct)));
        Assert.DoesNotContain("test.retire", await ToolsOf("report-bot"));
        var grants = await Json(await Alice.GetAsync("/v1/grants?toolId=test.retire", Ct));
        Assert.All(grants.EnumerateArray(), g => Assert.Equal("Revoked", g.GetProperty("status").GetString()));
    }

    [Fact]
    public async Task Exported_manifests_apply_without_changes()
    {
        var export = await Json(await Alice.GetAsync("/v1/manifests:export", Ct));
        var result = await Json(await Alice.PostAsJsonAsync("/v1/manifests:apply", export, Ct));
        Assert.Equal(0, result.GetProperty("created").GetInt32());
        Assert.Equal(0, result.GetProperty("updated").GetInt32());
        Assert.Equal(0, result.GetProperty("grantsAdded").GetInt32());
        Assert.Equal(0, result.GetProperty("grantsRevoked").GetInt32());
        Assert.True((await Json(await Alice.GetAsync("/v1/events:verify", Ct))).GetProperty("valid").GetBoolean());
    }

    [Fact]
    public async Task Change_log_detects_tampering()
    {
        var db = new NpgsqlConnectionStringBuilder(host.ConnectionString) { Database = "tamperdb" }.ConnectionString;
        await using var app = host.CreateApp(db);
        _ = app.Server; // creates and seeds tamperdb
        await using (var conn = new NpgsqlConnection(db))
        {
            await conn.OpenAsync(Ct);
            await using var cmd = new NpgsqlCommand("""UPDATE events SET "Actor" = 'user:mallory' WHERE "Revision" = 3""", conn);
            Assert.Equal(1, await cmd.ExecuteNonQueryAsync(Ct));
        }
        await using var scope = app.Services.CreateAsyncScope();
        var verify = await scope.ServiceProvider.GetRequiredService<Api.Domain.RegistryService>().VerifyChainAsync(Ct);
        Assert.False(verify.Valid);
        Assert.Equal(3, verify.BrokenAt);
    }

    [Fact]
    public async Task Each_tenant_sees_and_changes_only_its_own_registry()
    {
        var db = new NpgsqlConnectionStringBuilder(host.ConnectionString) { Database = "tenantdb" }.ConnectionString;
        await using var app = host.CreateApp(db);
        _ = app.Server; // creates tenantdb and seeds the default tenant (contoso)
        var erin = host.UserOf(app, "erin", "fabrikam", Approver);
        var alice = host.UserOf(app, "alice", null, Approver);   // no tid: the default tenant

        // fabrikam starts empty: contoso's agents and tools are not there, by list or by name.
        Assert.Empty((await Json(await erin.GetAsync("/v1/agents", Ct))).EnumerateArray());
        Assert.Equal(HttpStatusCode.NotFound, (await erin.GetAsync("/v1/agents/invoice-assistant", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await erin.GetAsync("/v1/tools/kb.search", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound,
            (await erin.PostAsJsonAsync("/v1/grants", new { agentId = "invoice-assistant", toolId = "kb.search" }, Ct)).StatusCode);

        // fabrikam's own report-bot: the same name as contoso's, its own row.
        Assert.Equal(HttpStatusCode.Created, (await erin.PostAsJsonAsync("/v1/agents",
            new { id = "report-bot", description = "fabrikam's", owner = "group:fab-data", autonomy = "Autonomous", riskTier = 1 }, Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Created, (await erin.PostAsJsonAsync("/v1/tools", Tool("ledger.read", 1), Ct)).StatusCode);
        Assert.Equal("group:fab-data", (await Json(await erin.GetAsync("/v1/agents/report-bot", Ct))).GetProperty("owner").GetString());
        Assert.NotEqual("group:fab-data", (await Json(await alice.GetAsync("/v1/agents/report-bot", Ct))).GetProperty("owner").GetString());
        Assert.Equal(HttpStatusCode.NotFound, (await alice.GetAsync("/v1/tools/ledger.read", Ct)).StatusCode);

        // People get their tenant's snapshot; gateway services get every tenant's, each entry naming its tenant.
        var mine = await Json(await erin.GetAsync("/v1/snapshot", Ct));
        Assert.Equal(["report-bot"], mine.GetProperty("agents").EnumerateArray().Select(a => a.GetProperty("id").GetString()!));
        var all = await Json(await host.ServiceOf(app).GetAsync("/v1/snapshot", Ct));
        Assert.Equal(["contoso", "fabrikam"], all.GetProperty("agents").EnumerateArray()
            .Where(a => a.GetProperty("id").GetString() == "report-bot").Select(a => a.GetProperty("tenant").GetString()!).Order());

        // One change log across tenants, still verifiable; each tenant reads its own entries.
        Assert.True((await Json(await alice.GetAsync("/v1/events:verify", Ct))).GetProperty("valid").GetBoolean());
        Assert.All((await Json(await erin.GetAsync("/v1/events", Ct))).EnumerateArray(),
            e => Assert.Equal("fabrikam", e.GetProperty("tenant").GetString()));

        // Gateway services (the SIEM export) read every tenant's changes, so they can follow the one chain without holes.
        var feed = (await Json(await host.ServiceOf(app).GetAsync("/v1/events?order=asc&limit=1000", Ct))).EnumerateArray().ToList();
        Assert.Equal(["contoso", "fabrikam"], feed.Select(e => e.GetProperty("tenant").GetString()!).Distinct().Order());
        for (var i = 1; i < feed.Count; i++)
            Assert.Equal(feed[i - 1].GetProperty("hash").GetString(), feed[i].GetProperty("prevHash").GetString());
    }

    // ---- helpers ----

    private sealed record ToolBody(string Id, string Owner, int RiskTier, string SideEffect, object Http, string Enforcement = "Enforce", string Description = "test tool", object? Guardrails = null);

    private static ToolBody Tool(string id, int tier) =>
        new(id, "group:qa", tier, "None", new { cluster = "invoices-api", method = "GET", path = "/" + id, audience = "tool:invoices-api" });

    private async Task<HttpResponseMessage> Put(HttpClient c, string url, object body, int? ifMatch = null)
    {
        using var req = new HttpRequestMessage(HttpMethod.Put, url) { Content = JsonContent.Create(body) };
        if (ifMatch is { } v) req.Headers.TryAddWithoutValidation("If-Match", $"\"{v}\"");
        return await c.SendAsync(req, Ct);
    }

    private async Task<string[]> ToolsOf(string agent) =>
        Find((await Json(await host.Service().GetAsync("/v1/snapshot", Ct))).GetProperty("agents"), agent)
            .GetProperty("tools").EnumerateArray().Select(t => t.GetString()!).ToArray();

    private static JsonElement Find(JsonElement array, string id) => array.EnumerateArray().Single(e => e.GetProperty("id").GetString() == id);

    private async Task<string?> Status(HttpResponseMessage resp)
    {
        var body = await Json(resp);
        Assert.True(resp.IsSuccessStatusCode, $"{(int)resp.StatusCode}: {body}");
        return body.GetProperty("status").GetString();
    }

    private async Task<JsonElement> Json(HttpResponseMessage resp)
    {
        var text = await resp.Content.ReadAsStringAsync(Ct);
        Assert.False(text.Length == 0, $"{(int)resp.StatusCode} {resp.RequestMessage?.Method} {resp.RequestMessage?.RequestUri} with no body; {resp.Headers.WwwAuthenticate}");
        return JsonDocument.Parse(text).RootElement.Clone();
    }
}
