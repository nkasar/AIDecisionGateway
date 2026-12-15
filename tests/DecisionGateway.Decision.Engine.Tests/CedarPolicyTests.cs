using System.Text.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.Infrastructure.Audit;
using DecisionGateway.Policy;
using DecisionGateway.PolicyTool;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using static DecisionGateway.Decision.Engine.Tests.TestHarness;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>P2.7: the Cedar policy stage, bundles (signing, reload, rollback) and replay, with the policies that ship.</summary>
public sealed class CedarPolicyTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static CedarWasm Wasm => TestHarness.Cedar; // compiling the module takes about a second: once per run
    private static readonly string CedarDir = Path.Combine(AppContext.BaseDirectory, "policies", "cedar");
    private static readonly (string Private, string Public) Key = BundleSignature.NewKeyPair();

    private static readonly GatewayPrincipal Alice = Delegated("alice", "invoice-assistant", "payments.pay", "invoices.read");
    private static DecisionRequest Pay(double amount) => Call("payments.pay", new { invoiceId = "INV-42", amount, currency = "USD" });

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static PolicyStore Store(bool requireSignature = false, string? bundlePath = null) =>
        new(Options.Create(new PolicyOptions { RequireSignature = requireSignature, PublicKey = Key.Public, Bundle = bundlePath }),
            NullLogger<PolicyStore>.Instance, runtime: Wasm);

    private static PolicyStore Shipped()
    {
        var store = Store();
        Assert.True(store.Activate(PolicyBundle.FromDirectory(CedarDir, "test"), signed: false, "test").Ok);
        return store;
    }

    /// <summary>The shipped policies with extra or replaced files, e.g. a shadow policy switched on.</summary>
    private static PolicyBundle Variant(string version, Func<string, string>? starter = null, params (string File, string Text)[] extra)
    {
        var b = PolicyBundle.FromDirectory(CedarDir);
        var policies = new SortedDictionary<string, string>(b.Policies, StringComparer.Ordinal);
        if (starter is not null) policies["starter.cedar"] = starter(policies["starter.cedar"]);
        foreach (var (f, t) in extra) policies[f] = t;
        return b with { Version = version, Policies = policies, Digest = PolicyBundle.ComputeDigest(b.Schema, policies) };
    }

    private static string Enforced(string starter) => starter.Replace("@mode(\"shadow\")\n", "");

    // ---------------- the shipped bundle ----------------

    [Fact]
    public async Task The_shipped_policies_validate_and_pass_their_tests()
    {
        var output = new StringWriter();
        var errors = new StringWriter();
        Assert.Equal(0, await Cli.RunAsync(["validate", CedarDir], output, errors));
        Assert.Contains("9 policies, valid against the schema", output.ToString());
        Assert.Equal(0, await Cli.RunAsync(["test", CedarDir], output, errors));
        Assert.Equal("", errors.ToString());
        Assert.Contains(", 0 failed", output.ToString());
    }

    [Fact]
    public void A_policy_that_does_not_match_the_schema_is_refused_and_the_active_bundle_stays()
    {
        using var store = Shipped();
        var bad = Variant("bad", extra: ("typo.cedar", "forbid (principal, action, resource) when { resource.sideEffekt == \"x\" };"));
        var outcome = store.Activate(bad, signed: false, "test");

        Assert.False(outcome.Ok);
        Assert.Contains("sideEffekt", outcome.Error);
        Assert.Equal("test", store.ActiveVersion);
        Assert.Contains("sideEffekt", store.Status().LastError);
    }

    // ---------------- the Policy stage in the pipeline ----------------

    [Fact]
    public async Task A_delegated_payment_in_business_hours_is_permitted_and_the_audit_keeps_what_the_policy_saw()
    {
        using var store = Shipped();
        var audit = new InMemoryAuditSink();
        var r = await new TestHarness { Policy = store, Audit = audit }.Engine.DecideAsync(Pay(100), Alice, Ct);

        Assert.Equal(DecisionOutcome.PermitWithObligations, r.Decision);
        Assert.Equal("bundle test", r.Stages.Single(s => s.Stage == "Policy").Detail);
        var trace = (await audit.GetAsync(r.DecisionId, Ct))!.Policy!;
        Assert.Equal(("test", "allow", "invoice-assistant", "payments.pay"), (trace.Bundle, trace.Result, trace.Request.Principal.Id, trace.Request.Resource.Id));
        Assert.Equal(["base"], trace.Policies);
        Assert.Equal("irreversible", trace.Request.Resource.Attrs["sideEffect"]!.GetValue<string>());
        Assert.Equal("user:alice", trace.Request.Context["user"]!.GetValue<string>());
        Assert.True((await audit.VerifyAsync(Ct)).Valid);
    }

    [Theory]
    [InlineData("2026-12-09T10:00:00Z", false)] // Wednesday 10:00
    [InlineData("2026-12-09T07:59:00Z", true)]  // before opening
    [InlineData("2026-12-09T18:00:00Z", true)]  // closing hour is outside
    [InlineData("2026-12-12T10:00:00Z", true)]  // Saturday
    public async Task Tier3_calls_outside_business_hours_need_approval(string at, bool needsApproval)
    {
        using var store = Shipped();
        var h = new TestHarness { Policy = store, Clock = new Clock(DateTimeOffset.Parse(at)), Hours = new BusinessHoursOptions() };
        var r = await h.Engine.DecideAsync(Pay(100), Alice, Ct);

        Assert.Equal(needsApproval ? DecisionOutcome.RequireApproval : DecisionOutcome.PermitWithObligations, r.Decision);
        if (needsApproval) Assert.Equal("POLICY.TIER3_OUTSIDE_BUSINESS_HOURS", r.Reasons.Single().Code);
    }

    [Fact]
    public async Task Business_hours_follow_the_configured_time_zone()
    {
        using var store = Shipped();
        // 16:00 UTC on a Wednesday is 08:00 in Los Angeles (PST, UTC-8): open there, but 07:00 is not.
        // IANA ids need ICU on Windows, which this project turns off (InvariantGlobalization); Linux reads tzdata.
        var hours = new BusinessHoursOptions { TimeZone = OperatingSystem.IsWindows() ? "Pacific Standard Time" : "America/Los_Angeles" };
        var open = await new TestHarness { Policy = store, Hours = hours, Clock = new Clock(DateTimeOffset.Parse("2026-12-09T16:00:00Z")) }
            .Engine.DecideAsync(Pay(100), Alice, Ct);
        var closed = await new TestHarness { Policy = store, Hours = hours, Clock = new Clock(DateTimeOffset.Parse("2026-12-09T15:00:00Z")) }
            .Engine.DecideAsync(Pay(100), Alice, Ct);
        Assert.Equal((DecisionOutcome.PermitWithObligations, DecisionOutcome.RequireApproval), (open.Decision, closed.Decision));
    }

    [Fact]
    public async Task A_valid_approval_grant_satisfies_a_policy_that_asks_for_approval()
    {
        using var store = Shipped();
        var approvals = new FakeApprovals();
        var h = new TestHarness { Policy = store, Approvals = approvals, Clock = new Clock(DateTimeOffset.Parse("2026-12-12T10:00:00Z")), Hours = new BusinessHoursOptions() };
        var held = await h.Engine.DecideAsync(Pay(100), Alice, Ct);
        Assert.Equal(DecisionOutcome.RequireApproval, held.Decision);

        var paid = await h.Engine.DecideAsync(Pay(100) with { Approval = approvals.Approve(Pay(100)) }, Alice, Ct);
        Assert.Equal(DecisionOutcome.PermitWithObligations, paid.Decision);
    }

    [Fact]
    public async Task Data_above_the_agents_ceiling_is_denied()
    {
        using var store = Shipped();
        var registry = LoadRegistry(agent: a => a.Id == "support-copilot" ? a with { MaxClassification = DataClassification.Internal } : a);
        var r = await new TestHarness { Policy = store, Registry = registry }.Engine.DecideAsync(
            Call("invoices.get", new { invoiceId = "INV-42" }), Delegated("bob", "support-copilot", "invoices.read"), Ct);

        Assert.Equal(DecisionOutcome.Deny, r.Decision);
        Assert.Equal(("POLICY.CLASSIFICATION_CEILING", "Policy"), (r.Reasons.Single().Code, r.Reasons.Single().Source));
    }

    [Fact]
    public async Task An_agent_acting_alone_on_an_irreversible_tool_needs_approval_from_the_policy_with_the_same_code_as_before()
    {
        using var store = Shipped();
        var registry = LoadRegistry(agent: a => a.Id == "report-bot" ? a with { RiskTier = 3 } : a);
        var request = Pay(10);
        var withPolicy = await new TestHarness { Policy = store, Registry = registry }.Engine.DecideAsync(request, Autonomous("report-bot", "payments.pay"), Ct);
        var builtIn = await new TestHarness { Registry = registry }.Engine.DecideAsync(request, Autonomous("report-bot", "payments.pay"), Ct);

        Assert.Equal(DecisionOutcome.RequireApproval, withPolicy.Decision);
        Assert.Equal(("POLICY.AUTONOMOUS_IRREVERSIBLE", "Policy"), (withPolicy.Reasons.Single().Code, withPolicy.Reasons.Single().Source));
        Assert.Equal("POLICY.AUTONOMOUS_IRREVERSIBLE", builtIn.Reasons.Single().Code); // the Principal stage's stand-in
        Assert.Equal("Principal", builtIn.Reasons.Single().Source);
    }

    [Fact]
    public async Task A_shadow_policy_never_changes_the_decision_but_is_recorded_and_counted()
    {
        using var store = Shipped();
        var audit = new InMemoryAuditSink();
        var factory = new Microsoft.Extensions.DependencyInjection.ServiceCollection().AddMetrics().BuildServiceProvider()
            .GetRequiredService<System.Diagnostics.Metrics.IMeterFactory>();
        var counted = new List<Dictionary<string, object?>>();
        using var listener = new System.Diagnostics.Metrics.MeterListener();
        listener.InstrumentPublished = (i, l) => { if (ReferenceEquals(i.Meter.Scope, factory) && i.Name == "gateway.policy.would_deny") l.EnableMeasurementEvents(i); };
        listener.SetMeasurementEventCallback<long>((_, _, tags, _) => { lock (counted) counted.Add(tags.ToArray().ToDictionary(t => t.Key, t => t.Value)); });
        listener.Start();
        var h = new TestHarness { Policy = store, Audit = audit, Metrics = new DecisionMetrics(factory) };
        var r = await h.Engine.DecideAsync(Call("invoices.get", new { invoiceId = "INV-42" }), Autonomous("report-bot", "invoices.read"), Ct);

        Assert.Equal(DecisionOutcome.Permit, r.Decision);
        Assert.Equal("bundle test; shadow would deny: autonomous-confidential", r.Stages.Single(s => s.Stage == "Policy").Detail);
        Assert.Equal(["autonomous-confidential"], (await audit.GetAsync(r.DecisionId, Ct))!.Policy!.WouldDeny);
        var tags = Assert.Single(counted);
        Assert.Equal(("autonomous-confidential", "report-bot", "invoices.get"), ((string)tags["gateway.policy"]!, (string)tags["gateway.agent"]!, (string)tags["gateway.tool"]!));
    }

    private sealed class StubEngine(string? version, PolicyResult? result = null) : IPolicyEngine
    {
        public string? ActiveVersion => version;
        public PolicyResult Evaluate(PolicyRequest request) => result!;
    }

    [Fact]
    public async Task Without_a_bundle_or_when_evaluation_fails_the_stage_denies()
    {
        var none = await new TestHarness { Policy = new StubEngine(null) }.Engine.DecideAsync(Pay(10), Alice, Ct);
        var failed = await new TestHarness { Policy = new StubEngine("v1", new PolicyResult(true, [], [], ["boom"], "v1")) }.Engine.DecideAsync(Pay(10), Alice, Ct);

        Assert.Equal(("POLICY.UNAVAILABLE", DecisionOutcome.Deny), (none.Reasons.Single().Code, none.Decision));
        Assert.Equal(("POLICY.EVALUATION_ERROR", DecisionOutcome.Deny), (failed.Reasons.Single().Code, failed.Decision));
    }

    [Fact]
    public async Task Many_concurrent_decisions_all_get_an_answer()
    {
        using var store = Shipped();
        var h = new TestHarness { Policy = store };
        var results = await Task.WhenAll(Enumerable.Range(0, 400).Select(i => Task.Run(() =>
            h.Engine.DecideAsync(i % 2 == 0 ? Pay(100) : Call("invoices.get", new { invoiceId = "INV-42" }),
                i % 2 == 0 ? Alice : Autonomous("report-bot", "invoices.read"), Ct), Ct)));
        Assert.Empty(results.SelectMany(r => r.Reasons).Where(r => r.Code.StartsWith("POLICY.") || r.Code.StartsWith("ENGINE.")).Select(r => r.Code + " " + r.Source + " " + r.Message).Distinct());
    }

    // ---------------- bundles: signing, reload, rollback ----------------

    [Fact]
    public void Bundles_must_be_signed_by_the_trusted_key()
    {
        var dir = Directory.CreateTempSubdirectory("policy").FullName;
        var path = Path.Combine(dir, "bundle.json");
        var bytes = PolicyBundle.FromDirectory(CedarDir, "v1").ToBytes();
        File.WriteAllBytes(path, bytes);
        using var store = Store(requireSignature: true, bundlePath: path);

        Assert.Contains("not signed", store.ReloadFromSource().Error);

        var (otherKey, _) = BundleSignature.NewKeyPair();
        File.WriteAllText(path + ".sig", BundleSignature.Sign(bytes, otherKey));
        Assert.Contains("Signature check failed", store.ReloadFromSource().Error);
        Assert.Null(store.ActiveVersion);

        File.WriteAllText(path + ".sig", BundleSignature.Sign(bytes, Key.Private));
        var ok = store.ReloadFromSource();
        Assert.True(ok.Ok && ok.Changed);
        Assert.Equal(("v1", true), (store.ActiveVersion, store.Status().Active!.Signed));
        Assert.Null(store.Status().LastError);

        // Edited after signing: refused, v1 stays.
        File.WriteAllBytes(path, [.. bytes.Take(bytes.Length - 2), (byte)' ', (byte)'}']);
        Assert.Contains("Signature check failed", store.ReloadFromSource().Error);
        Assert.Equal("v1", store.ActiveVersion);
    }

    [Fact]
    public void A_bundle_whose_content_does_not_match_its_digest_is_refused()
    {
        var bundle = PolicyBundle.FromDirectory(CedarDir, "v1");
        var forged = bundle with { Policies = new(bundle.Policies) { ["starter.cedar"] = "" } };
        Assert.Throws<InvalidDataException>(() => PolicyBundle.Parse(forged.ToBytes()));
    }

    [Fact]
    public async Task A_new_bundle_hot_reloads_and_rollback_brings_the_previous_one_back()
    {
        var dir = Directory.CreateTempSubdirectory("policy").FullName;
        var path = Path.Combine(dir, "bundle.json");
        void Write(PolicyBundle b)
        {
            var bytes = b.ToBytes();
            File.WriteAllBytes(path, bytes);
            File.WriteAllText(path + ".sig", BundleSignature.Sign(bytes, Key.Private));
        }
        Write(Variant("v1"));
        using var store = Store(requireSignature: true, bundlePath: path);
        var changes = new List<PolicyChange>();
        store.Changed += changes.Add;
        Assert.True(store.ReloadFromSource().Changed);
        Assert.False(store.ReloadFromSource().Changed); // file unchanged: nothing to do

        var h = new TestHarness { Policy = store };
        var read = Call("invoices.get", new { invoiceId = "INV-42" });
        var bot = Autonomous("report-bot", "invoices.read");
        Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(read, bot, Ct)).Decision);

        Write(Variant("v2", Enforced)); // the shadow policy switched on
        Assert.True(store.ReloadFromSource().Changed);
        var denied = await h.Engine.DecideAsync(read, bot, Ct);
        Assert.Equal(("v2", "POLICY.AUTONOMOUS_CONFIDENTIAL"), (store.ActiveVersion, denied.Reasons.Single().Code));

        var back = store.Rollback("user:bob", "too strict for the nightly report");
        Assert.True(back.Ok);
        Assert.Equal(DecisionOutcome.Permit, (await h.Engine.DecideAsync(read, bot, Ct)).Decision);
        Assert.False(store.ReloadFromSource().Changed); // polling does not undo the rollback
        Assert.Equal(("v1", "v2"), (store.Status().Active!.Version, store.Status().Previous!.Version));

        Assert.Equal([PolicyChangeKind.Loaded, PolicyChangeKind.Reloaded, PolicyChangeKind.RolledBack], changes.Select(c => c.Kind));
        Assert.Equal(("user:bob", "too strict for the nightly report", "v2"), (changes[2].Actor, changes[2].Reason, changes[2].Previous!.Version));
    }

    [Fact]
    public void Rollback_without_a_previous_bundle_is_refused()
    {
        using var store = Shipped();
        Assert.False(store.Rollback("user:bob", "x").Ok);
        Assert.Equal("test", store.ActiveVersion);
    }

    [Fact]
    public void Signatures_round_trip_and_use_the_cosign_blob_format()
    {
        var blob = "hello"u8.ToArray();
        var sig = BundleSignature.Sign(blob, Key.Private);
        Assert.True(BundleSignature.Verify(blob, sig, Key.Public));
        Assert.False(BundleSignature.Verify("hellO"u8, sig, Key.Public));
        Assert.Equal(0x30, Convert.FromBase64String(sig)[0]); // DER SEQUENCE, as cosign writes
    }

    [Fact]
    public void Shipped_dev_key_pair_matches()
    {
        var root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        var priv = File.ReadAllText(Path.Combine(root, "deploy", "policy", "dev-only-signing.key.pem"));
        var pub = File.ReadAllText(Path.Combine(root, "deploy", "policy", "dev-only-signing.pub.pem"));
        Assert.True(BundleSignature.Verify("x"u8, BundleSignature.Sign("x"u8, priv), pub));
    }

    // ---------------- replay ----------------

    [Fact]
    public async Task Replay_shows_which_recorded_decisions_a_new_bundle_would_change()
    {
        using var store = Shipped();
        var audit = new InMemoryAuditSink();
        var h = new TestHarness { Policy = store, Audit = audit };
        await h.Engine.DecideAsync(Call("invoices.get", new { invoiceId = "INV-42" }), Autonomous("report-bot", "invoices.read"), Ct);
        await h.Engine.DecideAsync(Call("kb.search", new { query = "vpn" }), Autonomous("report-bot", "kb.search"), Ct);
        await h.Engine.DecideAsync(Pay(100), Alice, Ct);
        var records = await audit.RecentAsync(10, Ct);

        var (next, _) = Wasm.Load(Variant("v2", Enforced));
        using (next)
        {
            var report = Replay.Compare(next!, records);
            Assert.Equal(3, report.Replayed);
            var change = Assert.Single(report.Changes);
            Assert.Equal(("invoices.get", "allow", "deny", "autonomous-confidential"),
                (change.Record.Tool, change.Before, change.After, change.AfterPolicies.Single()));
            var md = Replay.ToMarkdown(report);
            Assert.Contains("**1 decision(s) change:** allow → deny: 1", md);
            Assert.Contains("| report-bot | invoices.get |", md);
        }

        var (same, _) = Wasm.Load(PolicyBundle.FromDirectory(CedarDir, "same"));
        using (same)
        {
            var report = Replay.Compare(same!, records);
            Assert.Empty(report.Changes);
            Assert.Equal(1, report.WouldDeny["autonomous-confidential"]);
        }
    }

    [Fact]
    public async Task Replay_reads_records_exported_as_json_lines()
    {
        using var store = Shipped();
        var audit = new InMemoryAuditSink();
        await new TestHarness { Policy = store, Audit = audit }.Engine.DecideAsync(
            Call("invoices.get", new { invoiceId = "INV-42" }), Autonomous("report-bot", "invoices.read"), Ct);
        var file = Path.GetTempFileName();
        var web = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        await File.WriteAllLinesAsync(file, (await audit.RecentAsync(10, Ct)).Select(r => JsonSerializer.Serialize(r, web)), Ct);

        var bundleDir = Directory.CreateTempSubdirectory("bundle").FullName;
        var bundlePath = Path.Combine(bundleDir, "bundle.json");
        File.WriteAllBytes(bundlePath, Variant("v2", Enforced).ToBytes());
        var output = new StringWriter();
        Assert.Equal(3, await Cli.RunAsync(["replay", bundlePath, "--audit", file, "--fail-on-change"], output, new StringWriter()));
        Assert.Contains("allow → deny: 1", output.ToString());
    }
}
