using System.Diagnostics.Metrics;
using System.Text.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.Decision.Engine.Guardrails;
using DecisionGateway.Infrastructure.Audit;
using DecisionGateway.Policy;
using DecisionGateway.PolicyTool;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using static DecisionGateway.Decision.Engine.Tests.TestHarness;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>P3.1: the guardrail framework, the schema and secrets providers, and the Guardrails stage.</summary>
public sealed class GuardrailTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // Credential-shaped test values, assembled at run time so secret scanners don't flag this file.
    private static readonly string AwsKey = "AKIA" + "IOSFODNN7EXAMPLE";      // AWS's documented example key
    private static readonly string GitHubToken = "ghp_" + new string('a', 18) + new string('B', 18);
    private static readonly string PrivateKeyPem = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEow...\n-----END RSA PRIVATE KEY-----";
    private static readonly string StripeKey = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc";

    private static readonly GatewayPrincipal Alice = Delegated("alice", "invoice-assistant", "email.send");
    private static readonly GatewayPrincipal Bob = Delegated("bob", "support-copilot", "kb.search", "tickets.write");

    private static DecisionRequest Mail(string body, object? extra = null) => extra is null
        ? Call("email.send", new { to = "ap@contoso.com", subject = "Remittance", body })
        : Call("email.send", extra);

    private static IReadOnlyDictionary<string, JsonElement> Args(object o) =>
        JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(JsonSerializer.Serialize(o))!;

    private static GuardrailInput Input(object args, GuardrailUse? use = null) =>
        new("t.x", 3, GuardrailPhase.Input, Args(args), use ?? new GuardrailUse { Provider = "secrets" });

    // ---------------- secrets ----------------

    public static TheoryData<string, string> KnownSecrets => new()
    {
        { "aws-access-key", $"key is {AwsKey} ok" },
        { "github-token", $"token {GitHubToken}" },
        { "private-key", PrivateKeyPem },
        { "stripe-key", StripeKey },
        { "jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyOmFsaWNlIn0.c2lnbmF0dXJlLWJ5dGVz" }
    };

    [Theory]
    [MemberData(nameof(KnownSecrets))]
    public async Task Known_credential_formats_block(string kind, string text)
    {
        var r = await new SecretsGuardrail().EvaluateAsync(Input(new { body = text }), Ct);

        Assert.Equal(GuardrailVerdict.Block, r.Verdict);
        var f = Assert.Single(r.Findings);
        Assert.Equal(("secret." + kind, "/body"), (f.Kind, f.Location));
        Assert.True(f.Start >= 0 && f.End > f.Start && f.End <= text.Length);
    }

    [Fact]
    public async Task Secret_looking_assignments_and_random_strings_only_flag()
    {
        var assignment = await new SecretsGuardrail().EvaluateAsync(Input(new { body = "db password: Zx9!qLm2#Vr7pT" }), Ct);
        Assert.Equal(GuardrailVerdict.Flag, assignment.Verdict);
        Assert.Equal("secret.generic-secret", Assert.Single(assignment.Findings).Kind);

        var random = await new SecretsGuardrail().EvaluateAsync(Input(new { note = "use 9fK2pQ7xZ1mW4vB8nR3tY6uH0cJ5sL2eAa" }), Ct);
        Assert.Equal(GuardrailVerdict.Flag, random.Verdict);
        Assert.Equal("secret.high-entropy", Assert.Single(random.Findings).Kind);
    }

    [Theory]
    [InlineData("Remittance for invoice INV-42, paid 2026-12-12")]
    [InlineData("pin sha256:2eb52e95450ced9f8eb06fd97ba8af709a2098f0985c09c36ee189c8406d1105")]
    [InlineData("trace 550e8400-e29b-41d4-a716-446655440000")]
    [InlineData("password: short")]
    [InlineData("password: aaaaaaaaaaaaaaaa")]   // long enough, but not random
    [InlineData("https://intranet.contoso.com/kb/articles/reset-your-vpn-password-on-windows")]
    public async Task Ordinary_text_passes(string text)
    {
        Assert.Equal(GuardrailVerdict.Pass, (await new SecretsGuardrail().EvaluateAsync(Input(new { body = text }), Ct)).Verdict);
    }

    [Fact]
    public async Task Nested_values_are_scanned_and_located_by_json_pointer()
    {
        var r = await new SecretsGuardrail().EvaluateAsync(Input(new { payload = new { items = new[] { "fine", AwsKey } }, n = 4 }), Ct);
        Assert.Equal("/payload/items/1", Assert.Single(r.Findings).Location);
    }

    // ---------------- schema ----------------

    private static GuardrailUse SchemaUse(string schema) =>
        new() { Provider = "schema", Settings = JsonDocument.Parse($$"""{ "schema": {{schema}} }""").RootElement.Clone() };

    [Fact]
    public async Task Schema_blocks_arguments_that_do_not_match()
    {
        var use = SchemaUse("""{ "type": "object", "required": ["to"], "additionalProperties": false, "properties": { "to": { "type": "string", "maxLength": 10 } } }""");
        var p = new SchemaGuardrail();

        Assert.Equal(GuardrailVerdict.Pass, (await p.EvaluateAsync(Input(new { to = "a@b.c" }, use), Ct)).Verdict);
        var tooLong = await p.EvaluateAsync(Input(new { to = "someone@far.away.example" }, use), Ct);
        Assert.Equal(GuardrailVerdict.Block, tooLong.Verdict);
        Assert.Contains(tooLong.Findings, f => f.Kind == "schema.maxLength" && f.Location == "/to");
        var extra = await p.EvaluateAsync(Input(new { to = "a@b.c", bcc = "x@y.z" }, use), Ct);
        Assert.Contains(extra.Findings, f => f.Kind.StartsWith("schema.") && f.Location is "" or "/bcc");
        Assert.Equal(GuardrailVerdict.Block, (await p.EvaluateAsync(Input(new { }, use), Ct)).Verdict);
    }

    [Fact]
    public async Task Schemas_with_the_same_id_do_not_clash()
    {
        // JsonSchema.Net registers schemas globally by $id; each tool's schema is compiled in a registry of its own.
        var a = SchemaUse("""{ "$id": "https://example.test/args", "type": "object", "properties": { "n": { "type": "integer" } } }""");
        var b = SchemaUse("""{ "$id": "https://example.test/args", "type": "object", "properties": { "n": { "type": "string" } } }""");
        var p = new SchemaGuardrail();

        Assert.Equal(GuardrailVerdict.Pass, (await p.EvaluateAsync(Input(new { n = 1 }, a), Ct)).Verdict);
        Assert.Equal(GuardrailVerdict.Pass, (await p.EvaluateAsync(Input(new { n = "1" }, b), Ct)).Verdict);
        Assert.Equal(GuardrailVerdict.Block, (await p.EvaluateAsync(Input(new { n = "1" }, a), Ct)).Verdict);
    }

    // ---------------- the stage, with the shipped manifests ----------------

    [Fact]
    public async Task A_credential_in_an_email_is_denied_and_the_verdicts_are_audited()
    {
        var audit = new InMemoryAuditSink();
        var r = await new TestHarness { Audit = audit }.Engine.DecideAsync(Mail($"here is the key {AwsKey}"), Alice, Ct);

        Assert.Equal(DecisionOutcome.Deny, r.Decision);
        Assert.Equal("GUARDRAIL.SECRETS", r.Reasons[0].Code);
        Assert.Equal("Guardrails", r.Reasons[0].Source);
        Assert.DoesNotContain(AwsKey, JsonSerializer.Serialize(r));

        var record = (await audit.GetAsync(r.DecisionId, Ct))!;
        Assert.Equal(["schema", "secrets", "egress", "pii", "injection"], record.Guardrails!.Select(g => g.Provider));
        Assert.All(record.Guardrails!, g => Assert.StartsWith("1.0.0", g.Version));
        var secrets = record.Guardrails!.Single(g => g.Provider == "secrets");
        Assert.Equal((GuardrailVerdict.Block, "/body"), (secrets.Verdict!.Value, secrets.Findings.Single().Location));
        Assert.DoesNotContain(AwsKey, JsonSerializer.Serialize(record));
        Assert.True((await audit.VerifyAsync(Ct)).Valid); // the verdicts are part of the hashed record
    }

    [Fact]
    public async Task Arguments_outside_the_tool_schema_are_denied()
    {
        var r = await new TestHarness().Engine.DecideAsync(
            Mail("", new { to = "ap@contoso.com", subject = "Remittance", bcc = "someone@fabrikam.com" }), Alice, Ct);

        Assert.Equal(DecisionOutcome.Deny, r.Decision);
        Assert.Equal("GUARDRAIL.SCHEMA", r.Reasons[0].Code);
    }

    [Fact]
    public async Task Clean_calls_pass_and_tools_without_guardrails_skip_the_stage()
    {
        var audit = new InMemoryAuditSink();
        var h = new TestHarness { Audit = audit };

        var mail = await h.Engine.DecideAsync(Mail("Please find the remittance attached."), Alice, Ct);
        Assert.Equal(DecisionOutcome.PermitWithObligations, mail.Decision);
        Assert.Equal("pass", mail.Stages.Single(s => s.Stage == "Guardrails").Result);
        Assert.All((await audit.GetAsync(mail.DecisionId, Ct))!.Guardrails!, g => Assert.Equal(GuardrailVerdict.Pass, g.Verdict));

        var invoice = await h.Engine.DecideAsync(Call("invoices.get", new { invoiceId = "INV-42" }),
            Delegated("alice", "invoice-assistant", "invoices.read"), Ct);
        Assert.Null((await audit.GetAsync(invoice.DecisionId, Ct))!.Guardrails); // no guardrails: nothing recorded
    }

    [Fact]
    public async Task A_shadow_guardrail_never_changes_the_decision_but_is_recorded_and_counted()
    {
        var factory = new ServiceCollection().AddMetrics().BuildServiceProvider().GetRequiredService<IMeterFactory>();
        var counted = new List<(string Instrument, Dictionary<string, object?> Tags)>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (i, l) => { if (ReferenceEquals(i.Meter.Scope, factory) && i.Name.StartsWith("gateway.guardrail.")) l.EnableMeasurementEvents(i); };
        listener.SetMeasurementEventCallback<long>((i, _, tags, _) => { lock (counted) counted.Add((i.Name, tags.ToArray().ToDictionary(t => t.Key, t => t.Value))); });
        listener.Start();
        var audit = new InMemoryAuditSink();

        // kb.search ships with the secrets guardrail in shadow mode.
        var r = await new TestHarness { Audit = audit, Metrics = new DecisionMetrics(factory) }.Engine
            .DecideAsync(Call("kb.search", new { query = $"what is {AwsKey}" }), Bob, Ct);

        Assert.Equal(DecisionOutcome.Permit, r.Decision);
        Assert.Equal("shadow would block: secrets", r.Stages.Single(s => s.Stage == "Guardrails").Detail);
        var trace = (await audit.GetAsync(r.DecisionId, Ct))!.Guardrails!.Single(g => g.Provider == "secrets");
        Assert.Equal((GuardrailMode.Shadow, GuardrailVerdict.Block), (trace.Mode, trace.Verdict!.Value));
        var wouldBlock = Assert.Single(counted, c => c.Instrument == "gateway.guardrail.would_block");
        Assert.Equal(("secrets", "kb.search"), ((string)wouldBlock.Tags["gateway.guardrail"]!, (string)wouldBlock.Tags["gateway.tool"]!));
        var verdict = Assert.Single(counted, c => c.Instrument == "gateway.guardrail.verdicts" && (string)c.Tags["gateway.guardrail"]! == "secrets");
        Assert.Equal(("block", "Shadow"), ((string)verdict.Tags["gateway.guardrail_verdict"]!, (string)verdict.Tags["gateway.guardrail_mode"]!));
    }

    [Fact]
    public async Task A_flag_reaches_policy_and_the_starter_policy_asks_for_approval_on_tier_2_and_up()
    {
        using var store = Shipped();
        var flaggedMail = Mail("the db password: Zx9!qLm2#Vr7pT");

        var withPolicy = await new TestHarness { Policy = store }.Engine.DecideAsync(flaggedMail, Alice, Ct);
        Assert.Equal(DecisionOutcome.RequireApproval, withPolicy.Decision);
        Assert.Contains(withPolicy.Reasons, x => x.Code == "POLICY.GUARDRAIL_FLAGGED");
        Assert.Equal("flagged by secrets", withPolicy.Stages.Single(s => s.Stage == "Guardrails").Detail);

        // What policy saw: only the enforced flag.
        var audit = new InMemoryAuditSink();
        var again = await new TestHarness { Policy = store, Audit = audit }.Engine.DecideAsync(flaggedMail, Alice, Ct);
        var context = (await audit.GetAsync(again.DecisionId, Ct))!.Policy!.Request.Context;
        Assert.True(context["guardrails"]!["flagged"]!.GetValue<bool>());
        Assert.Equal("secrets", context["guardrails"]!["providers"]![0]!.GetValue<string>());
    }

    [Fact]
    public async Task A_flag_on_a_tier_0_tool_is_allowed()
    {
        using var store = Shipped();
        // Enforced on kb.search for this test (it ships in shadow mode).
        var registry = LoadRegistry(tool: t => t.Id == "kb.search"
            ? t with { Guardrails = new ToolGuardrails { Input = [new GuardrailUse { Provider = "secrets" }] } } : t);

        var r = await new TestHarness { Policy = store, Registry = registry }.Engine
            .DecideAsync(Call("kb.search", new { query = "password: Zx9!qLm2#Vr7pT" }), Bob, Ct);

        Assert.Equal(DecisionOutcome.Permit, r.Decision);
        Assert.Equal("flagged by secrets", r.Stages.Single(s => s.Stage == "Guardrails").Detail);
    }

    // ---------------- timeouts and fail mode ----------------

    private sealed class SlowProvider(string name, TimeSpan delay, bool ignoreToken = false) : IGuardrailProvider
    {
        public string Name => name;
        public string Version => "slow-1";
        public GuardrailPhase Phases => GuardrailPhase.Input;

        public async ValueTask<GuardrailResult> EvaluateAsync(GuardrailInput input, CancellationToken ct)
        {
            if (ignoreToken) Thread.Sleep(delay); else await Task.Delay(delay, ct);
            return GuardrailResult.Pass;
        }
    }

    private sealed class ThrowingProvider : IGuardrailProvider
    {
        public string Name => "secrets";
        public string Version => "broken-1";
        public GuardrailPhase Phases => GuardrailPhase.Input;
        public ValueTask<GuardrailResult> EvaluateAsync(GuardrailInput input, CancellationToken ct) => throw new InvalidOperationException("model not loaded");
    }

    private static IRegistry WithGuardrail(string toolId, GuardrailUse use) =>
        LoadRegistry(tool: t => t.Id == toolId ? t with { Guardrails = new ToolGuardrails { Input = [use] } } : t);

    [Theory]
    [InlineData(false)]
    [InlineData(true)] // a provider that ignores its cancellation token still can't hold the decision up
    public async Task A_provider_that_runs_out_of_time_fails_closed_on_tier_3(bool ignoreToken)
    {
        var audit = new InMemoryAuditSink();
        var h = new TestHarness
        {
            Audit = audit,
            Registry = WithGuardrail("email.send", new GuardrailUse { Provider = "secrets", TimeoutMs = 50 }),
            GuardrailProviders = [new SlowProvider("secrets", TimeSpan.FromSeconds(2), ignoreToken)]
        };

        var started = System.Diagnostics.Stopwatch.StartNew();
        var r = await h.Engine.DecideAsync(Mail("hello"), Alice, Ct);

        Assert.True(started.Elapsed < TimeSpan.FromSeconds(1), $"took {started.Elapsed}");
        Assert.Equal(DecisionOutcome.Deny, r.Decision);
        Assert.Equal("GUARDRAIL.UNAVAILABLE", r.Reasons[0].Code);
        var trace = Assert.Single((await audit.GetAsync(r.DecisionId, Ct))!.Guardrails!);
        Assert.Equal(("timeout", "slow-1"), (trace.Error, trace.Version));
        Assert.Null(trace.Verdict);
    }

    [Fact]
    public async Task Below_tier_2_a_provider_that_cannot_answer_fails_open_and_is_noted()
    {
        var h = new TestHarness
        {
            Registry = WithGuardrail("kb.search", new GuardrailUse { Provider = "secrets" }),
            GuardrailProviders = [new ThrowingProvider()]
        };

        var r = await h.Engine.DecideAsync(Call("kb.search", new { query = "reset vpn" }), Bob, Ct);

        Assert.Equal(DecisionOutcome.Permit, r.Decision);
        Assert.Equal("not checked (fail open below tier 2): secrets", r.Stages.Single(s => s.Stage == "Guardrails").Detail);
    }

    [Fact]
    public async Task An_unknown_provider_fails_closed_on_tier_2()
    {
        var h = new TestHarness { GuardrailProviders = [new SecretsGuardrail()] }; // no schema provider deployed
        var r = await h.Engine.DecideAsync(Call("tickets.create", new { queue = "support", title = "VPN down" }), Bob, Ct);

        Assert.Equal(DecisionOutcome.Deny, r.Decision);
        Assert.Equal("GUARDRAIL.UNAVAILABLE", r.Reasons[0].Code);
        Assert.Contains("(unavailable)", r.Reasons[0].Message);
    }

    [Fact]
    public async Task Providers_run_in_parallel()
    {
        var registry = LoadRegistry(tool: t => t.Id == "email.send" ? t with
        {
            // A generous budget each: this checks they overlap, not how fast a busy test machine is.
            Guardrails = new ToolGuardrails { Input = [.. new[] { "a", "b", "c" }.Select(p => new GuardrailUse { Provider = p, TimeoutMs = 1000 })] }
        } : t);
        var delay = TimeSpan.FromMilliseconds(100);
        var h = new TestHarness
        {
            Registry = registry,
            GuardrailProviders = [new SlowProvider("a", delay), new SlowProvider("b", delay), new SlowProvider("c", delay)]
        };

        var r = await h.Engine.DecideAsync(Mail("hello"), Alice, Ct);

        Assert.Equal(DecisionOutcome.PermitWithObligations, r.Decision);
        Assert.InRange(r.Stages.Single(s => s.Stage == "Guardrails").DurationMs, 90, 250); // not 300
    }

    // ---------------- manifest checks ----------------

    [Fact]
    public void Manifest_problems_are_reported()
    {
        Assert.Empty(GuardrailProviders.Problems(new ToolGuardrails
        {
            Input = [new GuardrailUse { Provider = "schema" }, new GuardrailUse { Provider = "secrets", TimeoutMs = 300 }],
            Output = [new GuardrailUse { Provider = "secrets", Mode = GuardrailMode.Shadow }]
        }));
        Assert.Contains("unknown guardrail provider 'toxicity'", GuardrailProviders.Problems(new ToolGuardrails { Input = [new GuardrailUse { Provider = "toxicity" }] }));
        Assert.Contains("guardrail 'egress' cannot check output", GuardrailProviders.Problems(new ToolGuardrails { Output = [new GuardrailUse { Provider = "egress" }] }));
        Assert.Contains("guardrail 'secrets' listed twice for input",
            GuardrailProviders.Problems(new ToolGuardrails { Input = [new GuardrailUse { Provider = "secrets" }, new GuardrailUse { Provider = "secrets" }] }));
        Assert.Contains("guardrail 'secrets' timeout must be 10-5000 ms",
            GuardrailProviders.Problems(new ToolGuardrails { Input = [new GuardrailUse { Provider = "secrets", TimeoutMs = 5 }] }));
    }

    [Fact]
    public void Shipped_guardrail_manifests_are_valid_and_their_schemas_compile()
    {
        foreach (var tool in LoadRegistry().ListToolsAsync(Ct).AsTask().Result.Where(t => t.Guardrails is not null))
        {
            Assert.Empty(GuardrailProviders.Problems(tool.Guardrails!));
            foreach (var use in tool.Guardrails!.Input.Where(u => u.Provider == "schema"))
                SchemaGuardrail.Compile(use.Settings!.Value.GetProperty("schema"));
        }
    }

    private static CedarWasm Wasm => TestHarness.Cedar;

    private static PolicyStore Shipped()
    {
        var store = new PolicyStore(Options.Create(new PolicyOptions { RequireSignature = false }), NullLogger<PolicyStore>.Instance, runtime: Wasm);
        Assert.True(store.Activate(PolicyBundle.FromDirectory(Path.Combine(AppContext.BaseDirectory, "policies", "cedar"), "test"), signed: false, "test").Ok);
        return store;
    }
}
