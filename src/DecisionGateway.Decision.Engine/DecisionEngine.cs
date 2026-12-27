using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Logging;

namespace DecisionGateway.Decision.Engine;

/// <summary>
/// Runs the ordered decision stages, combines their results and always writes an audit record.
/// Fails closed: any stage error is a deny.
/// </summary>
public sealed class DecisionEngine(
    IEnumerable<IDecisionStage> stages,
    IAuditSink audit,
    TimeProvider clock,
    ILogger<DecisionEngine> logger,
    DecisionMetrics? metrics = null,
    IApprovalGateway? approvals = null,
    ConsentLinks? consentLinks = null,
    IRunLedger? ledger = null,
    Risk.RiskMonitor? risk = null,
    AuditBacklog? backlog = null,
    Microsoft.Extensions.Options.IOptions<DecisionLimitOptions>? limits = null) : IDecisionEngine
{
    public static readonly ActivitySource ActivitySource = new("DecisionGateway.Decision");

    /// <summary>The audit write in <see cref="DecisionResponse.Stages"/>, last: not a check, but the caller waits for it.</summary>
    public const string AuditStage = "Audit";

    private readonly IDecisionStage[] _stages = stages.OrderBy(s => s.Order).ToArray();
    private readonly TimeSpan _limit = TimeSpan.FromSeconds((limits?.Value ?? new()).LimitSeconds);
    private readonly GrantReleases? _releases = approvals is null ? null : new(approvals, clock, logger);

    public Task<DecisionResponse> DecideAsync(DecisionRequest request, GatewayPrincipal principal, CancellationToken ct = default) =>
        DecideAsync(request, principal, null, ct);

    public async Task<DecisionResponse> DecideAsync(DecisionRequest request, GatewayPrincipal principal, string? enforcementPoint, CancellationToken ct = default)
    {
        using var activity = ActivitySource.StartActivity("gateway.decide");
        activity?.SetTag("gateway.tool", request.Tool);
        activity?.SetTag("gateway.subject", principal.Subject);
        if (enforcementPoint is not null) activity?.SetTag("gateway.pep", enforcementPoint);

        var started = Stopwatch.GetTimestamp();
        using var time = new DecisionTime(_limit, started, ct);
        var decisionId = "dec_" + Guid.CreateVersion7().ToString("N");
        var ctx = new DecisionContext { Request = request, Principal = principal, Now = clock.GetUtcNow() };
        var traces = new List<StageTrace>(_stages.Length);
        Reason? denial = null;

        foreach (var stage in _stages)
        {
            var t0 = Stopwatch.GetTimestamp();
            StageResult result;
            // One span per stage, so a trace shows where the time went (OpenFGA calls nest under "Relationship").
            using (var stageSpan = ActivitySource.StartActivity("gateway.stage " + stage.Name))
            {
                try
                {
                    result = await DecisionTime.Bounded(stage.EvaluateAsync(ctx, time.Checks), time.Checks);
                }
                catch (OperationCanceledException ex) when (time.Failed(ex))
                {
                    logger.LogError(ex, "Decision {DecisionId} ran out of time in stage {Stage}", decisionId, stage.Name);
                    stageSpan?.SetStatus(ActivityStatusCode.Error, "timeout");
                    result = StageResult.Deny("ENGINE.TIMEOUT", $"The check {stage.Name} didn't finish in time; failing closed.", stage.Name);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogError(ex, "Decision stage {Stage} failed", stage.Name);
                    stageSpan?.SetStatus(ActivityStatusCode.Error, ex.GetType().Name);
                    result = StageResult.Deny("ENGINE.STAGE_ERROR", $"Stage {stage.Name} failed; failing closed.", stage.Name);
                }
                stageSpan?.SetTag("gateway.stage_result", result switch
                {
                    StageResult.DenyResult => "deny",
                    StageResult.EscalateResult e => e.Kind.ToString(),
                    _ => "pass"
                });
            }
            var ms = Stopwatch.GetElapsedTime(t0).TotalMilliseconds;

            switch (result)
            {
                case StageResult.DenyResult d:
                    traces.Add(new StageTrace(stage.Name, "deny", ms, d.Reason.Code));
                    denial = d.Reason with { Source = d.Reason.Source ?? stage.Name };
                    break;
                case StageResult.EscalateResult e:
                    traces.Add(new StageTrace(stage.Name, e.Kind.ToString(), ms, e.Reason.Code));
                    var escalation = e.Reason with { Source = e.Reason.Source ?? stage.Name };
                    ctx.EscalationKinds.Add(e.Kind);
                    ctx.Escalations.Add(escalation);
                    (ctx.EscalationsByKind.TryGetValue(e.Kind, out var same) ? same : ctx.EscalationsByKind[e.Kind] = []).Add(escalation);
                    break;
                case StageResult.ContinueResult c:
                    traces.Add(new StageTrace(stage.Name, "pass", ms, c.Detail));
                    break;
            }
            if (denial is not null) break; // deny short-circuits
        }

        var (outcome, reasons) = Combine(denial, ctx);
        DecisionOutcome? shadow = null;
        if (IsShadowed(ctx, outcome, reasons))
        {
            shadow = outcome;
            reasons = [new Reason("SHADOW.NOT_ENFORCED", $"Shadow mode: enforcement would have returned {outcome}."), .. reasons];
            outcome = DecisionOutcome.Permit;
        }
        DecisionResponse? decided = null;
        try
        {
            string? approvalId = null;
            if (shadow is null)
                (outcome, reasons, approvalId) = await ApplyApprovalAsync(ctx, decisionId, outcome, reasons, time);
            if (outcome is DecisionOutcome.Permit or DecisionOutcome.PermitWithObligations && !await RecordRunAsync(ctx, decisionId, time) && shadow is null)
            {
                outcome = DecisionOutcome.Deny;
                reasons = [new Reason("RUN.LEDGER_UNAVAILABLE", "The run ledger is unavailable, so what this call gives the agent could not be recorded; failing closed.")];
            }
            AddDefaultObligations(ctx, outcome);
            if (outcome == DecisionOutcome.Permit && ctx.Obligations.Count > 0)
                outcome = DecisionOutcome.PermitWithObligations;

            var response = new DecisionResponse
            {
                DecisionId = decisionId,
                Decision = outcome,
                Reasons = reasons,
                Obligations = outcome is DecisionOutcome.Permit or DecisionOutcome.PermitWithObligations ? ctx.Obligations : [],
                Stages = traces,
                Resource = ctx.ResourceObject,
                DurationMs = Stopwatch.GetElapsedTime(started).TotalMilliseconds,
                ShadowDecision = shadow,
                ApprovalId = approvalId,
                StepUp = outcome == DecisionOutcome.RequireStepUp ? ctx.StepUp : null,
                Consent = outcome == DecisionOutcome.RequireConsent && ctx.Consent is { } needed ? needed with { Url = consentLinks?.UrlFor(needed) } : null,
                RetryAfterSeconds = RetryAfter(ctx, outcome, reasons)
            };

            decided = await AuditAsync(response, ctx, enforcementPoint, time);
        }
        finally
        {
            // Spent for a call that isn't permitted after all, or whose caller is gone: the approval can be used again.
            if (ctx.SpentGrant is { } spent && decided?.Decision is not (DecisionOutcome.Permit or DecisionOutcome.PermitWithObligations))
                await _releases!.ReleaseAsync(spent, decisionId);
        }
        try { if (risk is not null) await DecisionTime.Bounded(risk.ObserveAsync(ctx, decided, time.After), time.After); }
        catch (OperationCanceledException ex) when (time.Failed(ex)) { logger.LogWarning("Decision {DecisionId} was not counted in time", decisionId); }
        if (ctx.BudgetRefund is { } refund && decided.Decision is not (DecisionOutcome.Permit or DecisionOutcome.PermitWithObligations))
        {
            try { await DecisionTime.Bounded(refund(time.After), time.After); }
            catch (Exception ex) when (time.Failed(ex))
            {
                // Errs towards the caller's limits running out a little early, never towards extra calls.
                logger.LogWarning(ex, "Could not give back the budget charged for {DecisionId}", decisionId);
            }
        }
        activity?.SetTag("gateway.decision", decided.Decision.ToString());
        if (decided.ShadowDecision is { } sd) activity?.SetTag("gateway.shadow_decision", sd.ToString());
        activity?.SetTag("gateway.decision_id", decisionId);
        if (ctx.Agent is not null) activity?.SetTag("gateway.agent", ctx.Agent.Id);
        metrics?.Record(decided, ctx.Tool, ctx.Agent, enforcementPoint, Stopwatch.GetElapsedTime(started).TotalMilliseconds);
        return decided;
    }

    /// <summary>
    /// A permitted call that used an approval grant spends it (single use): if it was already spent, the call is denied.
    /// It is given back if the call isn't permitted after all (<see cref="GrantReleases"/>).
    /// A call that still needs approval opens a request (or finds the open one for the same call) so a person can decide.
    /// </summary>
    private async Task<(DecisionOutcome, IReadOnlyList<Reason>, string?)> ApplyApprovalAsync(
        DecisionContext ctx, string decisionId, DecisionOutcome outcome, IReadOnlyList<Reason> reasons, DecisionTime time)
    {
        if (ctx.Approval is { } grant && outcome == DecisionOutcome.Permit)
        {
            try
            {
                ctx.SpentGrant = grant;   // before the answer: a call that fails may have spent it
                if (!await approvals!.RedeemAsync(grant, decisionId, time.Checks).WaitAsync(time.Checks))
                {
                    ctx.SpentGrant = null;
                    return (DecisionOutcome.Deny, [new Reason("APPROVAL.GRANT_USED", $"Approval {grant.ApprovalId} was already used, or is no longer valid.", "ApprovalCheck")], null);
                }
            }
            catch (Exception ex) when (time.Failed(ex))
            {
                logger.LogError(ex, "Could not redeem approval {ApprovalId}", grant.ApprovalId);
                return (DecisionOutcome.Deny, [new Reason("APPROVAL.UNAVAILABLE", "The approval service is unavailable; failing closed.", "ApprovalCheck")], null);
            }
            return (outcome, [.. reasons, grant.Kind == ApprovalKind.Confirmation
                ? new Reason("STEPUP.CONFIRMED", $"The user confirmed this call on their device ({grant.ApprovalId}); grant used once.", "ApprovalCheck")
                : new Reason("APPROVAL.GRANTED", $"Approved in {grant.ApprovalId}; grant used once.", "ApprovalCheck")], null);
        }

        if (outcome == DecisionOutcome.RequireStepUp && ctx.Request.ConfirmOnDevice)
            return await RequestConfirmationAsync(ctx, decisionId, reasons, time);
        if (outcome != DecisionOutcome.RequireApproval || approvals is null || ctx.Tool is null || ctx.Agent is null) return (outcome, reasons, null);
        try
        {
            var id = await approvals.RequestAsync(Draft(ctx, decisionId, reasons) with { StepUpMet = ctx.StepUpMet }, time.Checks).WaitAsync(time.Checks);
            return (outcome, [.. reasons, new Reason("APPROVAL.REQUESTED", $"Approval request {id} is waiting for an approver.", "ApprovalCheck")], id);
        }
        catch (Exception ex) when (time.Failed(ex))
        {
            // Still not forwarded (RequireApproval is never executed); the agent just can't resume this time.
            logger.LogError(ex, "Could not open an approval request for {DecisionId}", decisionId);
            return (outcome, [.. reasons, new Reason("APPROVAL.UNAVAILABLE", "No approval request could be opened; try again later.", "ApprovalCheck")], null);
        }
    }

    /// <summary>
    /// Step-up for a user who isn't at the screen (CIBA): the approval service sends this exact call to the user's
    /// device; the call stays RequireStepUp, with the confirmation's id, until the user confirms and the agent retries
    /// with the confirmation grant. Only for a user the agent acts for: an autonomous agent has nobody to ask.
    /// </summary>
    private async Task<(DecisionOutcome, IReadOnlyList<Reason>, string?)> RequestConfirmationAsync(
        DecisionContext ctx, string decisionId, IReadOnlyList<Reason> reasons, DecisionTime time)
    {
        const DecisionOutcome outcome = DecisionOutcome.RequireStepUp;
        if (approvals is null || ctx.Tool is null || ctx.Agent is null || !ctx.Principal.IsDelegated) return (outcome, reasons, null);
        try
        {
            var id = await approvals.RequestAsync(Draft(ctx, decisionId, reasons) with
            {
                Kind = ApprovalKind.Confirmation,
                Policy = new ApprovalPolicy { Approvers = [ctx.Principal.Subject] }
            }, time.Checks).WaitAsync(time.Checks);
            return (outcome, [.. reasons, new Reason("STEPUP.CONFIRMATION_REQUESTED",
                $"Confirmation {id} was sent to the user's device; retry with its grant once they confirm.", "ApprovalCheck")], id);
        }
        catch (Exception ex) when (time.Failed(ex))
        {
            logger.LogError(ex, "Could not send a confirmation to the user's device for {DecisionId}", decisionId);
            return (outcome, [.. reasons, new Reason("STEPUP.CONFIRMATION_UNAVAILABLE",
                "The confirmation could not be sent to the user's device; ask them to sign in again instead.", "ApprovalCheck")], null);
        }
    }

    private static ApprovalDraft Draft(DecisionContext ctx, string decisionId, IReadOnlyList<Reason> reasons) => new()
    {
        DecisionId = decisionId,
        Tenant = ctx.Principal.TenantId,
        Subject = ctx.Principal.Subject,
        Actors = ctx.Principal.Actors.Count > 0 ? ctx.Principal.Actors : [ctx.Principal.PrimaryAgent!],
        Agent = ctx.Agent!.Id,
        AgentOwner = ctx.Agent.Owner,
        Tool = ctx.Tool!.Id,
        RiskTier = ctx.Tool.RiskTier,
        Arguments = ctx.Request.Arguments,
        ArgumentsHash = CanonicalJson.Hash(ctx.Request.Arguments),
        Resource = ctx.ResourceObject,
        Reasons = reasons,
        Policy = ctx.Tool.Approval ?? ApprovalPolicy.Default
    };

    /// <summary>Whole seconds until a call refused by a limit could succeed; null for other outcomes or when waiting won't help.</summary>
    private static int? RetryAfter(DecisionContext ctx, DecisionOutcome outcome, IReadOnlyList<Reason> reasons)
    {
        if (outcome != DecisionOutcome.Deny || ctx.RetryAt is not { } at || reasons.Count == 0 || !BudgetCodes.IsBudget(reasons[0].Code)) return null;
        return Math.Max(1, (int)Math.Ceiling((at - ctx.Now).TotalSeconds));
    }

    /// <summary>Deny &gt; RequireConsent &gt; RequireStepUp &gt; RequireApproval &gt; Permit.</summary>
    internal static (DecisionOutcome, IReadOnlyList<Reason>) Combine(Reason? denial, DecisionContext ctx)
    {
        if (denial is not null) return (DecisionOutcome.Deny, [denial]);
        // Consent first: there is no point signing in again or asking an approver for a call the user hasn't allowed.
        if (ctx.EscalationKinds.Contains(DecisionOutcome.RequireConsent)) return (DecisionOutcome.RequireConsent, ctx.Escalations);
        if (ctx.EscalationKinds.Contains(DecisionOutcome.RequireStepUp)) return (DecisionOutcome.RequireStepUp, ctx.Escalations);
        if (ctx.EscalationKinds.Contains(DecisionOutcome.RequireApproval)) return (DecisionOutcome.RequireApproval, ctx.Escalations);
        if (ctx.Tool is null) // nothing evaluated a tool: never permit by default
            return (DecisionOutcome.Deny, [new Reason("ENGINE.NO_APPLICABLE_PERMIT", "No stage produced an applicable permit.")]);
        return (DecisionOutcome.Permit, [new Reason("PERMIT", "All checks passed.")]);
    }

    /// <summary>
    /// Shadow mode lets a call through that enforcement would stop, so a new tool or agent can be watched
    /// before it is enforced. It never overrides the kill switch, engine failures or a missing tool, and
    /// both the tool and the calling agent must be known (unknown callers are always enforced). Nor does it override
    /// the registry lifecycle: a suspended, retired or not yet approved tool or agent is denied even in shadow mode
    /// (otherwise suspending a shadowed agent would change nothing, and an unreviewed switch to Shadow would apply).
    /// </summary>
    internal static bool IsShadowed(DecisionContext ctx, DecisionOutcome outcome, IReadOnlyList<Reason> reasons)
    {
        if (outcome is DecisionOutcome.Permit or DecisionOutcome.PermitWithObligations) return false;
        if (ctx.Tool is null || ctx.Agent is null) return false;
        // P3.10: an enforced agent stays enforced behind one on trial, so every agent in the chain must be in shadow mode.
        if (ctx.Tool.Enforcement != EnforcementMode.Shadow && ctx.Chain.Any(a => a.Enforcement != EnforcementMode.Shadow)) return false;
        return !reasons.Any(r => r.Code.StartsWith("KILLSWITCH.", StringComparison.Ordinal) ||
                                 r.Code.StartsWith("ENGINE.", StringComparison.Ordinal) ||
                                 // A user's "no" (or no "yes" yet) is theirs, not a rollout setting: shadow mode never overrides it.
                                 r.Code.StartsWith("CONSENT.", StringComparison.Ordinal) ||
                                 r.Code is "REQUEST.TOOL_NOT_APPROVED" or "PRINCIPAL.AGENT_NOT_APPROVED");
    }

    /// <summary>
    /// P3.3: a permitted call is taken to give the agent the tool's results (in-process calls never come back to the
    /// gateway), so the run ledger records it now: a tool whose results are untrusted taints the run, and confidential
    /// or restricted data raises the run's classification. False when the ledger could not record it.
    /// </summary>
    private async ValueTask<bool> RecordRunAsync(DecisionContext ctx, string decisionId, DecisionTime time)
    {
        if (ledger is null || ctx.Tool is not { } tool) return true;
        var seen = ctx.Run?.MaxClassification;
        var raise = tool.Classification is { } cls && cls >= DataClassification.Confidential && (seen is null || cls > seen) ? tool.Classification : null;
        var taint = tool.OutputTrust == OutputTrust.Untrusted;
        if (raise is null && !taint) return true;
        try
        {
            if (taint)
            {
                await DecisionTime.Bounded(ledger.MarkTaintedAsync(ctx.RunKey, tool.Id, time.Checks), time.Checks);
                metrics?.RunTainted("untrusted", tool.Id);
            }
            if (raise is { } level) await DecisionTime.Bounded(ledger.RaiseClassificationAsync(ctx.RunKey, level, time.Checks), time.Checks);
            return true;
        }
        catch (Exception ex) when (time.Failed(ex))
        {
            logger.LogError(ex, "Could not record {Tool} in the run ledger for {DecisionId}", tool.Id, decisionId);
            return false;
        }
    }

    /// <summary>What any agent in the chain may not see (P3.10): the result can reach all of them.</summary>
    private static IEnumerable<string> RedactForChain(IEnumerable<string> entities, DecisionContext ctx) =>
        ctx.Chain.Select(a => a.MaxClassification).DefaultIfEmpty(null)
            .SelectMany(max => OutputObligations.RedactFor(entities, max)).Distinct().Order(StringComparer.Ordinal);

    private static void AddDefaultObligations(DecisionContext ctx, DecisionOutcome outcome)
    {
        if (ctx.Tool is null || outcome is DecisionOutcome.Deny) return;
        if (ctx.Tool.RiskTier >= 2) ctx.Obligations.Add(new Obligation("audit.level", "full"));
        if (ctx.Tool.RiskTier >= 3) ctx.Obligations.Add(new Obligation("downstream.token.ttl", "60"));
        if (ctx.Tool.SideEffect != SideEffect.None) ctx.Obligations.Add(new Obligation("idempotency", "required"));
        if (outcome is DecisionOutcome.Permit or DecisionOutcome.PermitWithObligations) AddOutputObligations(ctx);
    }

    /// <summary>
    /// P3.4: the tool's output guardrails become obligations the enforcement point must carry out on the result. Shadow
    /// checks count too: the result still goes to the output check, which records them without acting.
    /// </summary>
    private static void AddOutputObligations(DecisionContext ctx)
    {
        if (ctx.Tool is not { Guardrails.Output: { Length: > 0 } uses } tool) return;
        ctx.Obligations.Add(new Obligation(OutputObligations.MaxBytes, (tool.Guardrails.OutputMaxBytes ?? OutputObligations.DefaultMaxBytes).ToString(System.Globalization.CultureInfo.InvariantCulture)));
        foreach (var use in uses)
        {
            switch (use.Provider)
            {
                case GuardrailProviders.Schema:
                    ctx.Obligations.Add(new Obligation(OutputObligations.Validate, GuardrailProviders.Schema));
                    break;
                case GuardrailProviders.Pii:
                    var entities = use.Settings is { ValueKind: System.Text.Json.JsonValueKind.Object } s && s.TryGetProperty("entities", out var e) && e.ValueKind == System.Text.Json.JsonValueKind.Array
                        ? e.EnumerateArray().Where(x => x.ValueKind == System.Text.Json.JsonValueKind.String).Select(x => x.GetString()!)
                        : PiiEntities.Default;
                    // Only what this agent isn't cleared for is masked; the rest is still looked for and recorded.
                    ctx.Obligations.Add(new Obligation(OutputObligations.Redact, string.Join(',', RedactForChain(entities, ctx))));
                    break;
                case GuardrailProviders.Injection:
                    ctx.Obligations.Add(new Obligation(OutputObligations.Scan, GuardrailProviders.Injection));
                    break;
                default:
                    ctx.Obligations.Add(new Obligation(OutputObligations.Scan, use.Provider));
                    break;
            }
        }
    }

    private async Task<DecisionResponse> AuditAsync(DecisionResponse response, DecisionContext ctx, string? enforcementPoint, DecisionTime time)
    {
        var record = new AuditRecord
        {
            DecisionId = response.DecisionId,
            Timestamp = ctx.Now,
            Tenant = ctx.Principal.TenantId,
            Subject = ctx.Principal.Subject,
            Actors = ctx.Principal.Actors,
            Tool = ctx.Request.Tool,
            Resource = ctx.ResourceObject,
            ArgumentsHash = HashArguments(ctx.Request.Arguments),
            Decision = response.Decision,
            Reasons = response.Reasons,
            Obligations = response.Obligations,
            Stages = response.Stages,
            DurationMs = response.DurationMs,
            TraceId = ctx.Request.TraceId ?? Activity.Current?.TraceId.ToString(),
            TaskId = ctx.Principal.TaskId,
            RunId = ctx.Request.RunId,
            ShadowDecision = response.ShadowDecision,
            EnforcementPoint = enforcementPoint,
            ApprovalId = response.ApprovalId ?? ctx.Approval?.ApprovalId,
            Policy = ctx.Policy,
            Guardrails = ctx.Guardrails.Count > 0 ? ctx.Guardrails : null,
            Risk = ctx.Risk
        };

        // Timed like a stage, for the caller, the metrics and the trace: under load the wait for the record to be stored
        // is most of a slow decision (docs/perf). The record itself can't hold it: it is sealed before the write.
        var t0 = Stopwatch.GetTimestamp();
        using var span = ActivitySource.StartActivity("gateway.audit");
        DecisionResponse Timed(DecisionResponse r, string result) => r with
        {
            Stages = [.. r.Stages, new StageTrace(AuditStage, result, Stopwatch.GetElapsedTime(t0).TotalMilliseconds)]
        };
        try
        {
            await DecisionTime.Bounded(audit.AppendAsync(record, time.Audit), time.Audit);
            return Timed(response, "pass");
        }
        catch (Exception ex) when (time.Failed(ex))
        {
            // Audit must not be lossy for risky tools: no audit, no permit.
            var risky = ctx.Tool is null || ctx.Tool.RiskTier >= 2;
            span?.SetStatus(ActivityStatusCode.Error, ex.GetType().Name);
            logger.LogError(ex, "Audit write failed for {DecisionId} (risky tool: {Risky})", response.DecisionId, risky);
            var denied = response.Decision == DecisionOutcome.Deny;
            // Low-risk calls go on only when their record is kept, to be written once the store works again.
            var kept = (denied || !risky) && backlog?.TryKeep(record, ex) == true;
            if (denied || kept) return Timed(response, "error");
            var refused = response with
            {
                Decision = DecisionOutcome.Deny,
                ShadowDecision = null, // no audit is enforced even in shadow mode
                Obligations = [],
                Reasons = [new Reason("AUDIT.UNAVAILABLE", risky
                    ? "Decision could not be audited; failing closed for a tier 2+ tool."
                    : "Decision could not be audited, and no more unaudited decisions can be kept; failing closed.")]
            };
            // What was decided in the end, not the permit nobody got.
            backlog?.TryKeep(record with { Decision = refused.Decision, ShadowDecision = null, Obligations = [], Reasons = refused.Reasons }, ex);
            return Timed(refused, "error");
        }
    }

    public static string HashArguments(IReadOnlyDictionary<string, JsonElement> args) => CanonicalJson.Hash(args);
}
