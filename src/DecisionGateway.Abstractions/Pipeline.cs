namespace DecisionGateway.Abstractions;

/// <summary>Mutable state passed through the decision pipeline for one request.</summary>
public sealed class DecisionContext
{
    public required DecisionRequest Request { get; init; }
    public required GatewayPrincipal Principal { get; init; }
    public required DateTimeOffset Now { get; init; }

    /// <summary>The agent calling now.</summary>
    public AgentDescriptor? Agent { get; set; }

    /// <summary>Every agent in the chain, <see cref="Agent"/> first (<see cref="GatewayPrincipal.Chain"/>), set by the Principal stage.</summary>
    public IReadOnlyList<AgentDescriptor> Chain { get; set; } = [];

    /// <summary>The lowest data ceiling declared in the chain; null when no agent declares one.</summary>
    public DataClassification? ChainCeiling => Chain.Min(a => a.MaxClassification);

    public ToolDescriptor? Tool { get; set; }

    /// <summary>FGA object the call acts on, e.g. <c>invoice:INV-42</c>.</summary>
    public string? ResourceObject { get; set; }

    public List<Obligation> Obligations { get; } = [];

    /// <summary>The run ledger's view of this call's run (P3.4), read by the Policy stage; null when no ledger is configured.</summary>
    public RunState? Run { get; set; }

    /// <summary>Where this call's run is kept in the run ledger.</summary>
    public RunKey RunKey => RunKey.Of(Principal.TenantId, Principal.Subject, Principal.Actors, Request.RunId ?? Principal.TaskId);
    public List<Reason> Escalations { get; } = [];
    public HashSet<DecisionOutcome> EscalationKinds { get; } = [];

    /// <summary>The escalation reasons by kind, so one kind can be satisfied (e.g. by an approval grant) without the others.</summary>
    public Dictionary<DecisionOutcome, List<Reason>> EscalationsByKind { get; } = [];

    /// <summary>A verified approval grant that satisfied this call's RequireApproval; spent once if the call is permitted.</summary>
    public ApprovalGrant? Approval { get; set; }

    /// <summary>Gives back what the Budget and Totals stages charged (quota, cost, run calls, totals) if the call ends up not permitted.</summary>
    public Func<CancellationToken, ValueTask>? BudgetRefund { get; set; }

    /// <summary>The approval this decision spent, or may have spent (no answer came); given back unless the call is permitted.</summary>
    public ApprovalGrant? SpentGrant { get; set; }

    /// <summary>Set by the StepUp stage when the user must sign in again more strongly.</summary>
    public StepUpChallenge? StepUp { get; set; }

    /// <summary>The tool needs step-up and the call has it: a recent strong sign-in, or a confirmation grant.</summary>
    public bool StepUpMet { get; set; }

    /// <summary>What the Policy stage asked and answered; written to the audit for replay.</summary>
    public PolicyTrace? Policy { get; set; }

    /// <summary>Set when the call needs the user's consent (RequireConsent).</summary>
    public ConsentNeeded? Consent { get; set; }

    /// <summary>Set by the Budget stage when it refuses a call that could succeed later.</summary>
    public DateTimeOffset? RetryAt { get; set; }

    /// <summary>Verdicts of the tool's input guardrails (P3.1), shadow ones included; written to the audit.</summary>
    public List<GuardrailTrace> Guardrails { get; } = [];

    /// <summary>The call's risk score and its signals (P3.6), set by the Risk stage; Cedar sees it as <c>context.risk</c>.</summary>
    public RiskTrace? Risk { get; set; }
}

public abstract record StageResult
{
    public static readonly StageResult Continue = new ContinueResult();

    public sealed record ContinueResult(string? Detail = null) : StageResult;
    public sealed record DenyResult(Reason Reason) : StageResult;

    /// <summary>Does not stop the pipeline: later stages may still deny.</summary>
    public sealed record EscalateResult(DecisionOutcome Kind, Reason Reason) : StageResult;

    public static StageResult Deny(string code, string message, string? source = null) => new DenyResult(new Reason(code, message, source));
    public static StageResult Ok(string detail) => new ContinueResult(detail);
}

public interface IDecisionStage
{
    string Name { get; }
    int Order { get; }
    ValueTask<StageResult> EvaluateAsync(DecisionContext context, CancellationToken ct);
}

public interface IDecisionEngine
{
    /// <param name="enforcementPoint">Authenticated PEP asking on the agent's behalf, if any; recorded in the audit.</param>
    Task<DecisionResponse> DecideAsync(DecisionRequest request, GatewayPrincipal principal, string? enforcementPoint, CancellationToken ct = default);

    /// <summary>A decision asked for by the agent itself (no enforcement point).</summary>
    Task<DecisionResponse> DecideAsync(DecisionRequest request, GatewayPrincipal principal, CancellationToken ct = default) =>
        DecideAsync(request, principal, null, ct);
}
