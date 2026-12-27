using System.Text.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.Decision.Engine;
using DecisionGateway.Decision.Engine.Guardrails;
using DecisionGateway.Infrastructure.Audit;
using DecisionGateway.Infrastructure.KillSwitch;
using DecisionGateway.Infrastructure.Registry;
using DecisionGateway.Registry.Client;
using Microsoft.Extensions.Logging.Abstractions;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>FGA stand-in: allows everything except checks listed in <see cref="Deny"/>; records what was asked.</summary>
public sealed class FakeFga : IFgaAuthorizer
{
    public HashSet<string> Deny { get; } = [];
    public bool Fail { get; set; }

    /// <summary>Never answer, not even when cancelled.</summary>
    public bool Frozen { get; set; }
    public List<FgaCheck> Received { get; } = [];
    public int Calls { get; private set; }

    public Task<IReadOnlyList<FgaCheckResult>> CheckAsync(IReadOnlyList<FgaCheck> checks, FgaConsistency consistency, CancellationToken ct = default)
    {
        lock (Received)
        {
            Calls++;
            Received.AddRange(checks);
        }
        if (Frozen) return new TaskCompletionSource<IReadOnlyList<FgaCheckResult>>().Task;
        return Task.FromResult<IReadOnlyList<FgaCheckResult>>(checks
            .Select(c => Fail ? new FgaCheckResult(c, false, "boom") : new FgaCheckResult(c, !Deny.Contains(c.ToString())))
            .ToList());
    }
}

public sealed class FailingAudit : IAuditSink
{
    public ValueTask<AuditRecord> AppendAsync(AuditRecord record, CancellationToken ct = default) => throw new IOException("audit down");
    public ValueTask<AuditRecord?> GetAsync(string decisionId, CancellationToken ct = default) => ValueTask.FromResult<AuditRecord?>(null);
    public ValueTask<IReadOnlyList<AuditRecord>> RecentAsync(int limit, CancellationToken ct = default) => ValueTask.FromResult<IReadOnlyList<AuditRecord>>([]);
    public ValueTask<AuditVerification> VerifyAsync(CancellationToken ct = default) => ValueTask.FromResult(new AuditVerification(false, 0, null, null));
    public ValueTask<AuditPage> SearchAsync(AuditQuery query, CancellationToken ct = default) => ValueTask.FromResult(new AuditPage([], null));
    public ValueTask<AuditRecordCheck?> CheckAsync(string decisionId, CancellationToken ct = default) => ValueTask.FromResult<AuditRecordCheck?>(null);
}

/// <summary>Owner alerts (P3.6) kept for the test to read.</summary>
public sealed class RecordingAlerts : IOwnerAlerts
{
    public List<OwnerAlert> Sent { get; } = [];
    public void Send(OwnerAlert alert) { lock (Sent) Sent.Add(alert); }
}

public sealed class TestHarness
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public FakeFga Fga { get; } = new();
    public InMemoryKillSwitch KillSwitch { get; } = new();
    public IAuditSink Audit { get; init; } = new InMemoryAuditSink();

    /// <summary>Keeps records the audit couldn't store. Default: one that isn't running, so nothing is written later.</summary>
    public AuditBacklog? Backlog { get; init; } = new(new FailingAudit(), Microsoft.Extensions.Options.Options.Create(new AuditBacklogOptions()), NullLogger<AuditBacklog>.Instance);
    public IRegistry Registry { get; init; } = LoadRegistry();
    public DecisionMetrics? Metrics { get; init; }

    /// <summary>The time limit of a decision. Long by default, so a busy machine doesn't fail other tests.</summary>
    public double LimitSeconds { get; init; } = 60;
    public IApprovalGateway? Approvals { get; init; }
    public IBudgetStore Budgets { get; init; } = new InMemoryBudgetStore();
    public TimeProvider Clock { get; init; } = TimeProvider.System;
    public InMemoryBudgetStore LocalBudgets { get; } = new();
    public ITotalStore Totals { get; init; } = new InMemoryTotalStore();

    /// <summary>Tokens users revoked (P2.6).</summary>
    public ITokenRevocations Revocations { get; init; } = new InMemoryTokenRevocations(TimeProvider.System);

    /// <summary>The Consent Center link RequireConsent answers carry.</summary>
    public string? ConsentPortal { get; init; } = "http://portal.test";

    /// <summary>Include the StepUp stage. Off by default so other tests don't have to sign their users in with MFA.</summary>
    public bool StepUp { get; init; }

    /// <summary>Include the Policy stage (Cedar, P2.7) with this engine. Off by default.</summary>
    public IPolicyEngine? Policy { get; init; }

    /// <summary>Business hours for the Policy stage. Default: always open, so tests don't depend on the clock.</summary>
    public BusinessHoursOptions Hours { get; init; } = new() { Start = 0, End = 24, Days = Enum.GetValues<DayOfWeek>() };

    /// <summary>
    /// Guardrail providers. Default: the built-in schema, secrets and egress checks, and the injection and PII
    /// providers talking to <see cref="ContentServices"/> instead of the classifier and Presidio.
    /// </summary>
    public IReadOnlyList<IGuardrailProvider>? GuardrailProviders { get; init; }

    /// <summary>One Cedar runtime for the whole run: compiling the module takes about a second of CPU.</summary>
    public static DecisionGateway.Policy.CedarWasm Cedar => LazyCedar.Value;
    private static readonly Lazy<DecisionGateway.Policy.CedarWasm> LazyCedar = new(() => new DecisionGateway.Policy.CedarWasm());

    /// <summary>Stand-ins for the injection classifier and Presidio (P3.2).</summary>
    public FakeContentServices ContentServices { get; } = new();

    /// <summary>The run ledger output checks taint and the Policy stage reads (P3.4).</summary>
    public IRunLedger Ledger { get; init; } = new InMemoryRunLedger(Microsoft.Extensions.Options.Options.Create(new RunLedgerOptions()));

    /// <summary>Risk scoring and error storms (P3.6) with these options. Off (null) by default.</summary>
    public DecisionGateway.Decision.Engine.Risk.RiskOptions? Risk { get; init; }
    public IRiskCounters RiskCounters { get; init; } = new DecisionGateway.Decision.Engine.Risk.InMemoryRiskCounters();
    public RecordingAlerts Alerts { get; } = new();
    private DecisionGateway.Decision.Engine.Risk.RiskBaselines? _baselines;
    public DecisionGateway.Decision.Engine.Risk.RiskBaselines Baselines =>
        _baselines ??= new(Microsoft.Extensions.Options.Options.Create(Risk ?? new()));

    private IDecisionStage[] RiskStages => Risk is null ? [] :
    [
        new DecisionGateway.Decision.Engine.Risk.RiskStage(RiskCounters, Baselines, Microsoft.Extensions.Options.Options.Create(Risk),
            NullLogger<DecisionGateway.Decision.Engine.Risk.RiskStage>.Instance, Metrics, Ledger)
    ];

    public DecisionGateway.Decision.Engine.Risk.RiskMonitor? Monitor => Risk is null ? null :
        new(RiskCounters, Microsoft.Extensions.Options.Options.Create(Risk), Audit, Clock,
            NullLogger<DecisionGateway.Decision.Engine.Risk.RiskMonitor>.Instance, Metrics, Alerts, Backlog);

    /// <summary>The output check, sharing this harness's audit trail, registry, providers and ledger.</summary>
    public DecisionGateway.Decision.Engine.Guardrails.OutputGuard Output => new(Audit, Registry, Providers(), Metrics, Ledger, Clock);

    private IReadOnlyList<IGuardrailProvider> Providers()
    {
        IReadOnlyList<IGuardrailProvider> providers = GuardrailProviders ??
        [
            new SchemaGuardrail(), new SecretsGuardrail(), new EgressGuardrail(Registry),
            new DecisionGateway.Infrastructure.Guardrails.InjectionGuardrail(ContentServices.Client()),
            new DecisionGateway.Infrastructure.Guardrails.PiiGuardrail(ContentServices.Client(), Registry)
        ];
        // As the decision service does at start-up: compile the tools' schemas outside any call's time budget.
        new GuardrailWarmup(providers, Registry, Microsoft.Extensions.Logging.Abstractions.NullLogger<GuardrailWarmup>.Instance)
            .StartAsync(CancellationToken.None).GetAwaiter().GetResult();
        return providers;
    }

    public DecisionEngine Engine => new(
        [
            new KillSwitchStage(KillSwitch),
            new RequestValidationStage(Registry),
            new PrincipalStage(Registry, Policy, Revocations),
            .. RiskStages,
            new ScopeStage(),
            new RelationshipStage(Fga),
            new ArgumentRuleStage(),
            new GuardrailsStage(Providers(), Metrics, policy: Policy is not null ? new PolicyDecidesGuardrailFlags() : null),
            .. (Policy is not null ? new IDecisionStage[] { new PolicyStage(Policy, Microsoft.Extensions.Options.Options.Create(Hours), Metrics, Ledger) } : []),
            .. (StepUp ? new IDecisionStage[] { new StepUpStage() } : []),
            new BudgetStage(Budgets, NullLogger<BudgetStage>.Instance, Metrics, LocalBudgets, Alerts, RiskCounters),
            new TotalsStage(Totals, NullLogger<TotalsStage>.Instance),
            new ApprovalStage(Approvals)
        ],
        Audit, Clock, NullLogger<DecisionEngine>.Instance, Metrics, Approvals,
        new ConsentLinks(Microsoft.Extensions.Options.Options.Create(new ConsentOptions { PortalUrl = ConsentPortal })), Ledger, Monitor, Backlog,
        Microsoft.Extensions.Options.Options.Create(new DecisionLimitOptions { LimitSeconds = LimitSeconds }));

    /// <summary>The real manifests from /policies, so tests cover what ships.</summary>
    public static IRegistry LoadRegistry(Func<AgentDescriptor, AgentDescriptor>? agent = null, Func<ToolDescriptor, ToolDescriptor>? tool = null)
    {
        var dir = Path.Combine(AppContext.BaseDirectory, "policies", "manifests");
        var agents = JsonSerializer.Deserialize<List<AgentDescriptor>>(File.ReadAllText(Path.Combine(dir, "agents.json")), Json)!;
        var tools = JsonSerializer.Deserialize<List<ToolDescriptor>>(File.ReadAllText(Path.Combine(dir, "tools.json")), Json)!;
        var domains = JsonSerializer.Deserialize<List<DomainList>>(File.ReadAllText(Path.Combine(dir, "domains.json")), Json)!;
        return new JsonFileRegistry(agents.Select(agent ?? (a => a)), tools.Select(tool ?? (t => t)), domains);
    }

    /// <summary>The key thumbprint test tokens are bound to (agents of tier 2 and up need DPoP-bound tokens, P2.8).</summary>
    public const string TestKey = "test-dpop-key";

    public static GatewayPrincipal Delegated(string user, string agent, params string[] scopes) =>
        new($"user:{user}", [$"agent:{agent}"], "contoso", scopes.ToHashSet(), DpopThumbprint: TestKey);

    public static GatewayPrincipal Autonomous(string agent, params string[] scopes) =>
        new($"agent:{agent}", [], "contoso", scopes.ToHashSet(), DpopThumbprint: TestKey);

    public static DecisionRequest Call(string tool, object args) => new()
    {
        Tool = tool,
        Arguments = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(JsonSerializer.Serialize(args))!
    };
}

/// <summary>
/// Plays the injection classifier (<c>POST /v1/injection</c>) and Presidio's analyzer (<c>POST /analyze</c>) for
/// tests: injection is any text with "ignore" + "instructions" (or what <see cref="Injection"/> says); PII is 16-digit
/// card numbers, US SSNs and IBANs.
/// </summary>
public sealed class FakeContentServices : HttpMessageHandler
{
    public int InjectionCalls, PresidioCalls;
    public TimeSpan Delay { get; set; }
    public bool Down { get; set; }

    /// <summary>Which texts count as injections, in place of the "ignore" + "instructions" rule (the security suite).</summary>
    public Func<string, bool>? Injection { get; set; }

    /// <summary>The classifier ran out of its time budget: arguments come back read in part.</summary>
    public bool OutOfTime { get; set; }

    public HttpClient Client() => new(this, disposeHandler: false) { BaseAddress = new Uri("http://content.test/") };

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        if (Delay > TimeSpan.Zero) await Task.Delay(Delay, ct);
        if (Down) return new HttpResponseMessage(System.Net.HttpStatusCode.ServiceUnavailable);
        using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(ct));
        object result;
        if (request.RequestUri!.AbsolutePath == "/v1/injection")
        {
            Interlocked.Increment(ref InjectionCalls);
            var max = body.RootElement.GetProperty("maxTokens").GetInt32();
            result = new
            {
                model = "fake-injection@test",
                results = body.RootElement.GetProperty("texts").EnumerateArray().Select(t =>
                {
                    var text = t.GetString()!;
                    var tokens = text.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length + 2;
                    var lower = text.ToLowerInvariant();
                    var injected = Injection?.Invoke(text) ?? (lower.Contains("ignore") && lower.Contains("instructions"));
                    var windows = body.RootElement.TryGetProperty("windows", out var w) && w.ValueKind == JsonValueKind.True;
                    var sentences = body.RootElement.TryGetProperty("sentences", out var s) && s.ValueKind == JsonValueKind.True;
                    double? score = tokens > (windows || sentences ? 4096 : max) ? null : injected ? 0.99999 : 0.01;
                    return new { score, tokens, partial = sentences && OutOfTime };
                }).ToArray()
            };
        }
        else
        {
            Interlocked.Increment(ref PresidioCalls);
            var text = body.RootElement.GetProperty("text").GetString()!;
            var wanted = body.RootElement.GetProperty("entities").EnumerateArray().Select(e => e.GetString()).ToHashSet();
            var hits = new List<object>();
            foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(text, @"\b(?:\d[ -]?){15}\d\b"))
                if (wanted.Contains("CREDIT_CARD")) hits.Add(new { entity_type = "CREDIT_CARD", start = m.Index, end = m.Index + m.Length, score = 1.0 });
            foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(text, @"\b\d{3}-\d{2}-\d{4}\b"))
                if (wanted.Contains("US_SSN")) hits.Add(new { entity_type = "US_SSN", start = m.Index, end = m.Index + m.Length, score = 0.85 });
            foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(text, @"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b"))
                if (wanted.Contains("IBAN_CODE")) hits.Add(new { entity_type = "IBAN_CODE", start = m.Index, end = m.Index + m.Length, score = 1.0 });
            result = hits;
        }
        return new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = System.Net.Http.Json.JsonContent.Create(result) };
    }
}

