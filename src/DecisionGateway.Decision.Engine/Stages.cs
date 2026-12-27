using System.Globalization;
using System.Text.Json;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace DecisionGateway.Decision.Engine;

/// <summary>Stage 1: global, tenant, agent and tool kill switches. A stopped agent stops every chain it is in (P3.10).</summary>
public sealed class KillSwitchStage(IKillSwitch killSwitch) : IDecisionStage
{
    public string Name => "KillSwitch";
    public int Order => 100;

    public async ValueTask<StageResult> EvaluateAsync(DecisionContext ctx, CancellationToken ct)
    {
        KillSwitchEntry? hit;
        try { hit = await FindAsync(killSwitch, ctx.Principal, ctx.Request.Tool, ct); }
        catch (KillSwitchUnavailableException)
        {
            // Every tier: an emergency stop may be in force.
            return StageResult.Deny("KILLSWITCH.UNAVAILABLE", "Kill switches can't be checked right now; failing closed.");
        }
        return hit is null
            ? StageResult.Continue
            : StageResult.Deny($"KILLSWITCH.{hit.Scope.ToString().ToUpperInvariant()}",
                $"Kill switch active for {hit.Scope} '{hit.Target}': {hit.Reason}");
    }

    /// <summary>The first switch that stops this tool for any agent in the chain.</summary>
    internal static async ValueTask<KillSwitchEntry?> FindAsync(IKillSwitch killSwitch, GatewayPrincipal p, string tool, CancellationToken ct)
    {
        if (p.Chain.Count == 0) return await killSwitch.FindActiveAsync(p.TenantId, null, tool, ct);
        foreach (var agent in p.Chain.Distinct(StringComparer.Ordinal))
            if (await killSwitch.FindActiveAsync(p.TenantId, GatewayPrincipal.IdOf(agent), tool, ct) is { } hit) return hit;
        return null;
    }
}

/// <summary>Stage 2: the tool exists, is approved, its arguments can be read only one way, and the required ones are present.</summary>
public sealed class RequestValidationStage(IRegistry registry) : IDecisionStage
{
    public string Name => "RequestValidation";
    public int Order => 200;

    public async ValueTask<StageResult> EvaluateAsync(DecisionContext ctx, CancellationToken ct)
    {
        var tool = await registry.ForTenant(ctx.Principal.TenantId).GetToolAsync(ctx.Request.Tool, ct);
        if (tool is null) return StageResult.Deny("REQUEST.UNKNOWN_TOOL", $"Tool '{ctx.Request.Tool}' is not registered.");
        if (tool.Status != LifecycleStatus.Approved) return StageResult.Deny("REQUEST.TOOL_NOT_APPROVED", $"Tool '{tool.Id}' is {tool.Status}.");

        if (Ambiguous(tool, ctx.Request.Arguments) is { } ambiguous) return StageResult.Deny("REQUEST.AMBIGUOUS_ARGUMENT", ambiguous);

        var required = tool.RequiredArguments.Concat(tool.Resource is { } r ? [r.IdArgument] : []).Distinct();
        foreach (var arg in required)
        {
            if (!ctx.Request.Arguments.TryGetValue(arg, out var v) || v.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
                return StageResult.Deny("REQUEST.MISSING_ARGUMENT", $"Argument '{arg}' is required by '{tool.Id}'.");
        }

        ctx.Tool = tool;
        if (tool.Resource is { } binding)
        {
            var id = ctx.Request.Arguments[binding.IdArgument];
            var idText = id.ValueKind == JsonValueKind.String ? id.GetString() : id.GetRawText();
            if (string.IsNullOrWhiteSpace(idText) || idText.Contains(' ') || idText.Contains('#') || idText.Contains(':'))
                return StageResult.Deny("REQUEST.INVALID_RESOURCE_ID", $"Argument '{binding.IdArgument}' is not a valid object id.");
            ctx.ResourceObject = $"{binding.Type}:{idText}";
        }
        return StageResult.Ok($"tool tier {tool.RiskTier}");
    }

    /// <summary>
    /// Many tools read argument names ignoring case and take the last of a repeated name (P3.10): with both <c>amount</c>
    /// and <c>Amount</c>, the gateway checks one and the tool pays the other. So names that differ only in case, names
    /// repeated inside an object, and another spelling of an argument the manifest checks are refused.
    /// </summary>
    private static string? Ambiguous(ToolDescriptor tool, IReadOnlyDictionary<string, JsonElement> args)
    {
        var seen = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, value) in args)
        {
            if (!seen.TryAdd(name, name)) return $"Arguments '{seen[name]}' and '{name}' differ only in case.";
            if (Repeated(value) is { } inner) return $"'{inner}' is given more than once inside '{name}'.";
        }
        var known = tool.RequiredArguments
            .Concat(tool.ArgumentRules.Select(r => r.Argument))
            .Concat(tool.Resource is { } r ? [r.IdArgument, .. r.ConditionArguments.Values] : [])
            .Concat((tool.Guardrails?.Input ?? []).SelectMany(g => g.Arguments));
        foreach (var name in known)
            if (seen.TryGetValue(name, out var sent) && sent != name) return $"Argument '{sent}' must be spelled '{name}'.";
        return null;
    }

    /// <summary>A name that occurs twice (ignoring case) in one object, at any depth.</summary>
    private static string? Repeated(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Array)
            return value.EnumerateArray().Select(Repeated).FirstOrDefault(n => n is not null);
        if (value.ValueKind != JsonValueKind.Object) return null;
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in value.EnumerateObject())
            if (!names.Add(p.Name)) return p.Name;
            else if (Repeated(p.Value) is { } inner) return inner;
        return null;
    }
}

/// <summary>Stage 3: the calling agent is registered, approved, cleared for the tool's tier, and used in its declared mode.</summary>
/// <remarks>Without a policy engine it also asks for approval when an agent acting on its own calls an irreversible tool;
/// with one, the Cedar policy <c>autonomous-irreversible</c> does that (same reason code).</remarks>
public sealed class PrincipalStage(IRegistry registry, IPolicyEngine? policy = null, ITokenRevocations? revocations = null,
    ILogger<PrincipalStage>? logger = null) : IDecisionStage
{
    public string Name => "Principal";
    public int Order => 300;

    public async ValueTask<StageResult> EvaluateAsync(DecisionContext ctx, CancellationToken ct)
    {
        var p = ctx.Principal;
        var tenantRegistry = registry.ForTenant(p.TenantId);   // P3.9: the caller's tenant's agents only
        if (p.PrimaryAgent is null)
            return StageResult.Deny("PRINCIPAL.NO_AGENT", "Requests must come from an agent; a plain user token is not accepted.");

        // Every agent in the chain must be registered and approved.
        var chain = new List<AgentDescriptor>();
        foreach (var actor in p.Chain)
        {
            var a = await tenantRegistry.GetAgentAsync(GatewayPrincipal.IdOf(actor), ct);
            if (a is null) return StageResult.Deny("PRINCIPAL.UNKNOWN_AGENT", $"{actor} is not registered.");
            if (a.Status != LifecycleStatus.Approved) return StageResult.Deny("PRINCIPAL.AGENT_NOT_APPROVED", $"{actor} is {a.Status}.");
            chain.Add(a);
        }

        var agent = chain[0];   // the one calling now
        ctx.Agent = agent;
        ctx.Chain = chain;
        var tool = ctx.Tool!;

        string? revoked;
        try { revoked = await RevokedAsync(revocations, p, ct); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // P3.7: like limits, the revocation list fails closed from tier 2 and is skipped below it.
            if (tool.RiskTier >= 2)
            {
                (logger ?? NullLogger<PrincipalStage>.Instance).LogError(ex, "Revoked tokens can't be checked; failing closed for tier {Tier} tool {Tool}", tool.RiskTier, tool.Id);
                return StageResult.Deny("CONSENT.REVOCATIONS_UNAVAILABLE", "Revoked tokens can't be checked right now; failing closed for a tier 2+ tool.");
            }
            (logger ?? NullLogger<PrincipalStage>.Instance).LogWarning("Revoked tokens can't be checked ({Error}); carrying on for tier {Tier} tool {Tool}", ex.Message, tool.RiskTier, tool.Id);
            revoked = null;
        }
        if (revoked is not null)
            return StageResult.Deny("CONSENT.TOKEN_REVOKED", $"{p.Subject} revoked {revoked}'s access; tokens issued before the revocation are refused.");

        // P2.8: an agent whose tokens must be DPoP-bound is refused with a bearer token, wherever it came from.
        if (p.DpopThumbprint is null && Dpop.RequiredFor(agent))
            return StageResult.Deny("DPOP.REQUIRED", $"{agent.Id} must use a DPoP-bound token (RFC 9449); this one is not bound to a key.");

        if (agent.Autonomy == AgentAutonomy.Delegated && !p.IsDelegated)
            return StageResult.Deny("PRINCIPAL.DELEGATION_REQUIRED", $"{agent.Id} is a delegated agent and must act on behalf of a user.");

        // P3.5: no chain longer than its strictest agent allows, or with an agent in it twice (who may ask whom is checked in OpenFGA, stage Relationship).
        if (Delegation.Invalid(chain) is { } deep) return StageResult.Deny(deep.Code, deep.Message);

        // P3.10: every agent in the chain, so a lower-tier agent gets nothing more by asking a higher-tier one.
        if (chain.FirstOrDefault(a => a.RiskTier < tool.RiskTier) is { } low)
            return StageResult.Deny("PRINCIPAL.AGENT_TIER_TOO_LOW", $"{low.Id} is approved for tier {low.RiskTier}; {tool.Id} is tier {tool.RiskTier}.");

        if (policy is null && !p.IsDelegated && tool.SideEffect == SideEffect.Irreversible)
            return new StageResult.EscalateResult(DecisionOutcome.RequireApproval,
                new Reason("POLICY.AUTONOMOUS_IRREVERSIBLE", $"Autonomous agents need approval for irreversible tool {tool.Id}."));

        return StageResult.Ok($"{agent.Id} ({agent.Autonomy}, tier {agent.RiskTier})");
    }

    /// <summary>
    /// The agent in the token's chain whose access the user revoked after the token was issued, if any (P2.6). Times
    /// are whole seconds (<c>iat</c>), so a token issued in the same second as the revocation is refused too.
    /// </summary>
    public static async ValueTask<string?> RevokedAsync(ITokenRevocations? revocations, GatewayPrincipal p, CancellationToken ct)
    {
        if (revocations is null || !p.IsDelegated) return null;
        revocations = revocations.ForTenant(p.TenantId);
        foreach (var actor in p.Actors)
        {
            if (await revocations.RevokedBeforeAsync(p.Subject, actor, ct) is { } cutoff
                && (p.IssuedAt is not { } iat || iat.ToUnixTimeSeconds() <= cutoff.ToUnixTimeSeconds()))
                return actor;
        }
        return null;
    }
}

/// <summary>Stage 4: the token's scopes cover what the tool requires.</summary>
public sealed class ScopeStage : IDecisionStage
{
    public string Name => "Scope";
    public int Order => 400;

    public ValueTask<StageResult> EvaluateAsync(DecisionContext ctx, CancellationToken ct)
    {
        var missing = ctx.Tool!.RequiredScopes.Where(s => !ctx.Principal.Scopes.Contains(s)).ToArray();
        return ValueTask.FromResult(missing.Length == 0
            ? StageResult.Continue
            : StageResult.Deny("SCOPE.INSUFFICIENT", $"Token lacks scope(s): {string.Join(", ", missing)}."));
    }
}

/// <summary>
/// Stage 5: OpenFGA relationship checks. Effective permission is the intersection of
/// agent grants, user grants, consent and the user's (or autonomous agent's) right on the resource.
/// </summary>
public sealed class RelationshipStage(IFgaAuthorizer fga) : IDecisionStage
{
    public string Name => "Relationship";
    public int Order => 500;

    public async ValueTask<StageResult> EvaluateAsync(DecisionContext ctx, CancellationToken ct)
    {
        var checks = BuildChecks(ctx);
        var consistency = ctx.Tool!.RiskTier >= 2 ? FgaConsistency.HigherConsistency : FgaConsistency.MinimizeLatency;
        var results = await fga.ForTenant(ctx.Principal.TenantId).CheckAsync(checks, consistency, ct);   // P3.9: the tenant's store

        var failed = results.FirstOrDefault(r => r.Error is not null);
        if (failed is not null)
            return StageResult.Deny("FGA.UNAVAILABLE", $"Authorization check failed ({failed.Error}); failing closed.");

        // A hop no agent's manifest allows is refused first: nothing else in the chain matters then (P3.5).
        if (results.FirstOrDefault(r => !r.Allowed && Delegation.IsDelegationCheck(r.Check)) is { } hop)
        {
            var reason = Delegation.NotAllowed(hop.Check);
            return StageResult.Deny(reason.Code, reason.Message);
        }

        var denied = results.FirstOrDefault(r => !r.Allowed && !IsConsent(r.Check));
        if (denied is not null)
            return StageResult.Deny("FGA.RELATIONSHIP_MISSING", $"Not allowed: {denied.Check}.");

        // Everything else allows the call: only the user's consent is missing (never given, expired, revoked, or for
        // another task). The user can give it, so ask rather than refuse (P2.6).
        if (results.FirstOrDefault(r => !r.Allowed) is { } consent)
        {
            var p = ctx.Principal;
            // delegation:<agent>/<tool>: in a chain, the first agent the user hasn't allowed (P3.5).
            var agent = consent.Check.Object["delegation:".Length..consent.Check.Object.IndexOf('/')];
            ctx.Consent = new ConsentNeeded(p.Subject, agent, ctx.Tool!.Id, TaskOf(ctx), null);
            return new StageResult.EscalateResult(DecisionOutcome.RequireConsent, new Reason("CONSENT.REQUIRED",
                $"{p.Subject} has not allowed agent:{agent} to use {ctx.Tool.Id} for them{(TaskOf(ctx) is { } t ? $" in task {t}" : "")}, or that consent has ended."));
        }

        var cached = results.Count(r => r.FromCache);
        return StageResult.Ok($"{results.Count} checks passed ({cached} from cache)");
    }

    public const string ConsentRelation = "delegator";

    /// <summary>The FGA object for one agent using one tool for a user: <c>delegation:invoice-assistant/payments.pay</c>.</summary>
    public static string DelegationObject(string agentId, string toolId) => $"delegation:{agentId}/{toolId}";

    private static bool IsConsent(FgaCheck c) => c.Relation == ConsentRelation && c.Object.StartsWith("delegation:", StringComparison.Ordinal);

    /// <summary>The task a task-bound consent must match: the call's run id, else the token's task id.</summary>
    public static string? TaskOf(DecisionContext ctx) => ctx.Request.RunId ?? ctx.Principal.TaskId;

    internal static List<FgaCheck> BuildChecks(DecisionContext ctx, bool includeConsent = true)
    {
        var p = ctx.Principal;
        var tool = ctx.Tool!;
        var toolObj = $"tool:{tool.Id}";
        var cacheable = tool.RiskTier <= 1;
        var checks = new List<FgaCheck>();

        // Agent-side grant, for every agent in the chain (attenuation: never more than the weakest link).
        foreach (var actor in p.Chain)
            checks.Add(new FgaCheck(actor, "allowed_agent", toolObj, Cacheable: cacheable));
        // P3.5: each agent in the chain was asked by one whose manifest lets it ask.
        checks.AddRange(Delegation.Checks(p.Chain, cacheable));

        // Whose right to the object counts: the user's, or for agents acting on their own every agent in the chain, so one
        // that may not see an object doesn't get it by asking an agent that may (P3.5).
        var principalsForResource = p.Chain;
        // Group membership comes from the user's token on every request instead of being stored in OpenFGA,
        // so it is exactly as fresh as the identity provider's token.
        IReadOnlyList<FgaTuple>? membership = p.IsDelegated && p.Groups is { Count: > 0 } groups
            ? groups.Select(g => new FgaTuple(p.Subject, "member", $"group:{g}")).ToList()
            : null;
        if (p.IsDelegated)
        {
            // The user's consent for this tool, for every agent in the chain (P3.5): an agent the user hasn't allowed gets
            // nothing by asking one they have. It depends on the time and the task, so it is never cached.
            if (includeConsent)
                foreach (var actor in p.Actors.Distinct(StringComparer.Ordinal))
                    checks.Add(new FgaCheck(p.Subject, ConsentRelation, DelegationObject(GatewayPrincipal.IdOf(actor), tool.Id),
                        new Dictionary<string, object>
                        {
                            ["current_time"] = ctx.Now.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
                            ["current_task"] = TaskOf(ctx) ?? ""
                        }));
            checks.Add(new FgaCheck(p.Subject, "allowed_user", toolObj, Cacheable: cacheable, ContextualTuples: membership));
            principalsForResource = [p.Subject];
        }

        if (ctx.ResourceObject is not null && tool.Resource is { } binding)
        {
            var condition = new Dictionary<string, object>();
            foreach (var (param, argName) in binding.ConditionArguments)
            {
                if (ctx.Request.Arguments.TryGetValue(argName, out var v) && v.ValueKind == JsonValueKind.Number)
                    condition[param] = v.GetDouble();
            }
            foreach (var who in principalsForResource)
                checks.Add(new FgaCheck(who, binding.Relation, ctx.ResourceObject,
                    condition.Count > 0 ? condition : null, Cacheable: cacheable && condition.Count == 0, ContextualTuples: membership));
        }
        return checks;
    }
}

/// <summary>Stage 6: declarative argument rules from the tool manifest.</summary>
public sealed class ArgumentRuleStage : IDecisionStage
{
    public string Name => "ArgumentRules";
    public int Order => 600;

    public ValueTask<StageResult> EvaluateAsync(DecisionContext ctx, CancellationToken ct)
    {
        StageResult? escalation = null;
        foreach (var rule in ctx.Tool!.ArgumentRules)
        {
            if (!ctx.Request.Arguments.TryGetValue(rule.Argument, out var value)) continue;
            var error = Violation(rule, value);
            if (error is null) continue;

            var reason = new Reason(
                rule.OnViolation == RuleViolation.Deny ? "ARGUMENT.RULE_VIOLATION" : "ARGUMENT.APPROVAL_REQUIRED",
                rule.Message ?? error);
            if (rule.OnViolation == RuleViolation.Deny) return ValueTask.FromResult<StageResult>(new StageResult.DenyResult(reason));
            escalation ??= new StageResult.EscalateResult(DecisionOutcome.RequireApproval, reason);
        }
        return ValueTask.FromResult(escalation ?? StageResult.Continue);
    }

    internal static string? Violation(ArgumentRule rule, JsonElement value)
    {
        switch (rule.Type)
        {
            case "number":
                if (value.ValueKind != JsonValueKind.Number || !value.TryGetDecimal(out var n))
                    return $"'{rule.Argument}' must be a number.";
                if (rule.Min is { } min && n < min) return $"'{rule.Argument}' must be at least {min}.";
                if (rule.Max is { } max && n > max) return $"'{rule.Argument}' must be at most {max}.";
                return null;
            case "string":
                if (value.ValueKind != JsonValueKind.String) return $"'{rule.Argument}' must be a string.";
                if (rule.Allowed is { Length: > 0 } allowed && !allowed.Contains(value.GetString(), StringComparer.OrdinalIgnoreCase))
                    return $"'{rule.Argument}' must be one of: {string.Join(", ", allowed)}.";
                return null;
            case "emailDomain":
                if (value.ValueKind != JsonValueKind.String) return $"'{rule.Argument}' must be an email address.";
                var email = value.GetString()!;
                var at = email.LastIndexOf('@');
                if (at <= 0 || at == email.Length - 1) return $"'{rule.Argument}' is not a valid email address.";
                var domain = email[(at + 1)..];
                if (rule.Allowed is { Length: > 0 } domains && !domains.Contains(domain, StringComparer.OrdinalIgnoreCase))
                    return $"Recipient domain '{domain}' is outside the allowed domains.";
                return null;
            default:
                return $"Unknown rule type '{rule.Type}' on '{rule.Argument}'; failing closed.";
        }
    }
}

/// <summary>
/// Last stage: a call that needs approval or step-up may carry a signed grant for exactly this call. A valid approval
/// grant satisfies the RequireApproval, and the step-up too when the request was opened after step-up was met; a
/// confirmation grant (the user confirmed on their device, CIBA) satisfies the RequireStepUp. The engine spends the
/// grant once the call is permitted. A grant never overrides a deny: earlier denials stop the pipeline before this
/// stage, and escalations the grant doesn't cover still apply.
/// </summary>
public sealed class ApprovalStage(IApprovalGateway? approvals = null) : IDecisionStage
{
    public string Name => "ApprovalCheck";
    public int Order => 900;

    public async ValueTask<StageResult> EvaluateAsync(DecisionContext ctx, CancellationToken ct)
    {
        var text = ctx.Request.Approval;
        var needsApproval = ctx.EscalationKinds.Contains(DecisionOutcome.RequireApproval);
        var needsStepUp = ctx.EscalationKinds.Contains(DecisionOutcome.RequireStepUp);
        if (!needsApproval && !needsStepUp)
            return text is null ? StageResult.Continue : StageResult.Ok("grant not needed; ignored");
        if (string.IsNullOrWhiteSpace(text)) return StageResult.Ok(needsApproval ? "approval required, no grant" : "step-up required, no grant");
        if (approvals is null) return StageResult.Deny("APPROVAL.UNAVAILABLE", "Approval grants can't be checked here; failing closed.");

        var (grant, error) = await approvals.VerifyAsync(text, ct);
        if (grant is null) return StageResult.Deny("APPROVAL.INVALID_GRANT", $"The approval grant is not valid: {error}");
        var p = ctx.Principal;
        var actors = p.Actors.Count > 0 ? p.Actors : [p.PrimaryAgent!];
        if (grant.Tool != ctx.Tool!.Id)
            return StageResult.Deny("APPROVAL.GRANT_MISMATCH", $"The grant approves {grant.Tool}, not {ctx.Tool.Id}.");
        if (grant.ArgumentsHash != CanonicalJson.Hash(ctx.Request.Arguments))
            return StageResult.Deny("APPROVAL.GRANT_MISMATCH", "The arguments differ from the ones that were approved.");
        if (grant.Tenant != p.TenantId)
            return StageResult.Deny("APPROVAL.GRANT_MISMATCH", "The grant was issued in a different tenant.");
        if (grant.Subject != p.Subject || !grant.Actors.SequenceEqual(actors, StringComparer.Ordinal))
            return StageResult.Deny("APPROVAL.GRANT_MISMATCH", "The grant was issued for a different user or agent.");

        if (grant.Kind == ApprovalKind.Confirmation)
        {
            if (!needsStepUp) return StageResult.Ok($"confirmation {grant.ApprovalId} not needed; ignored");
            ctx.Approval = grant;
            Satisfy(ctx, DecisionOutcome.RequireStepUp);
            ctx.StepUpMet = true;
            return StageResult.Ok($"confirmed on the user's device ({grant.ApprovalId})");
        }
        if (!needsApproval) return StageResult.Ok($"approval {grant.ApprovalId} not needed; ignored");
        ctx.Approval = grant;
        Satisfy(ctx, DecisionOutcome.RequireApproval);
        if (grant.StepUp && needsStepUp)
        {
            Satisfy(ctx, DecisionOutcome.RequireStepUp);
            ctx.StepUpMet = true;
            return StageResult.Ok($"approval {grant.ApprovalId} verified; step-up was met when it was requested");
        }
        return StageResult.Ok($"approval {grant.ApprovalId} verified");
    }

    private static void Satisfy(DecisionContext ctx, DecisionOutcome kind)
    {
        var satisfied = ctx.EscalationsByKind.GetValueOrDefault(kind) ?? [];
        ctx.Escalations.RemoveAll(r => satisfied.Contains(r));
        ctx.EscalationKinds.Remove(kind);
        if (kind == DecisionOutcome.RequireStepUp) ctx.StepUp = null;
    }
}

/// <summary>
/// Step-up (RFC 9470): a delegated call to a tool whose policy needs it (by default every tier-3 tool) must come from a
/// user who signed in with MFA within the tool's max age. Otherwise the call escalates to RequireStepUp with the
/// <c>acr_values</c> and <c>max_age</c> the user must meet; the agent has the user sign in again and retries.
/// Autonomous agents have no user to step up (their irreversible calls need approval instead).
/// </summary>
public sealed class StepUpStage : IDecisionStage
{
    public string Name => "StepUp";
    public int Order => 650;

    public ValueTask<StageResult> EvaluateAsync(DecisionContext ctx, CancellationToken ct)
    {
        var p = ctx.Principal;
        var policy = StepUpPolicy.Effective(ctx.Tool!);
        if (!policy.Required) return ValueTask.FromResult(StageResult.Continue);
        if (!p.IsDelegated) return ValueTask.FromResult(StageResult.Ok("no user to step up (autonomous)"));
        if (AuthStrength.Meets(p.Acr, p.AuthTime, policy, ctx.Now))
        {
            ctx.StepUpMet = true;
            return ValueTask.FromResult(StageResult.Ok($"{p.Acr} sign-in {(int)(ctx.Now - p.AuthTime!.Value).TotalSeconds} s ago"));
        }

        ctx.StepUp = new StepUpChallenge(policy.Acr, policy.MaxAgeSeconds);
        var why = !AuthStrength.Satisfies(p.Acr, policy.Acr)
            ? $"signed in with {p.Acr ?? "an unknown method"}"
            : p.AuthTime is { } t ? $"signed in {(int)(ctx.Now - t).TotalMinutes} minutes ago" : "sign-in time unknown";
        return ValueTask.FromResult<StageResult>(new StageResult.EscalateResult(DecisionOutcome.RequireStepUp,
            new Reason("STEPUP.REQUIRED", $"{ctx.Tool!.Id} needs a {policy.Acr} sign-in within {policy.MaxAgeSeconds / 60} minutes; the user {why}.")));
    }
}
