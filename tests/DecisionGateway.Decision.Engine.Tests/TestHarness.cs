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
    public List<FgaCheck> Received { get; } = [];
    public int Calls { get; private set; }

    public Task<IReadOnlyList<FgaCheckResult>> CheckAsync(IReadOnlyList<FgaCheck> checks, FgaConsistency consistency, CancellationToken ct = default)
    {
        lock (Received)
        {
            Calls++;
            Received.AddRange(checks);
        }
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

public sealed class TestHarness
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public FakeFga Fga { get; } = new();
    public InMemoryKillSwitch KillSwitch { get; } = new();
    public IAuditSink Audit { get; init; } = new InMemoryAuditSink();
    public IRegistry Registry { get; init; } = LoadRegistry();
    public DecisionMetrics? Metrics { get; init; }
    public IApprovalGateway? Approvals { get; init; }
    public IBudgetStore Budgets { get; init; } = new InMemoryBudgetStore();
    public TimeProvider Clock { get; init; } = TimeProvider.System;
    public InMemoryBudgetStore LocalBudgets { get; } = new();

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

    /// <summary>Guardrail providers (P3.1). Default: the built-in schema and secrets checks.</summary>
    public IReadOnlyList<IGuardrailProvider> GuardrailProviders { get; init; } =
        [new SchemaGuardrail(), new SecretsGuardrail()];

    public DecisionEngine Engine => new(
        [
            new KillSwitchStage(KillSwitch),
            new RequestValidationStage(Registry),
            new PrincipalStage(Registry, Policy, Revocations),
            new ScopeStage(),
            new RelationshipStage(Fga),
            new ArgumentRuleStage(),
            new GuardrailsStage(GuardrailProviders, Metrics),
            .. (Policy is not null ? new IDecisionStage[] { new PolicyStage(Policy, Microsoft.Extensions.Options.Options.Create(Hours), Metrics) } : []),
            .. (StepUp ? new IDecisionStage[] { new StepUpStage() } : []),
            new BudgetStage(Budgets, NullLogger<BudgetStage>.Instance, Metrics, LocalBudgets),
            new ApprovalStage(Approvals)
        ],
        Audit, Clock, NullLogger<DecisionEngine>.Instance, Metrics, Approvals,
        new ConsentLinks(Microsoft.Extensions.Options.Options.Create(new ConsentOptions { PortalUrl = ConsentPortal })));

    /// <summary>The real manifests from /policies, so tests cover what ships.</summary>
    public static IRegistry LoadRegistry(Func<AgentDescriptor, AgentDescriptor>? agent = null, Func<ToolDescriptor, ToolDescriptor>? tool = null)
    {
        var dir = Path.Combine(AppContext.BaseDirectory, "policies", "manifests");
        var agents = JsonSerializer.Deserialize<List<AgentDescriptor>>(File.ReadAllText(Path.Combine(dir, "agents.json")), Json)!;
        var tools = JsonSerializer.Deserialize<List<ToolDescriptor>>(File.ReadAllText(Path.Combine(dir, "tools.json")), Json)!;
        return new JsonFileRegistry(agents.Select(agent ?? (a => a)), tools.Select(tool ?? (t => t)));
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
