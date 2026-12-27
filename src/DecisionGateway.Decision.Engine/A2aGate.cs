using System.Text.Json;
using System.Text.RegularExpressions;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Decision.Engine;

/// <summary>What the A2A proxy asks (P3.5): may the caller ask <see cref="Agent"/> to act for it, with this message?</summary>
public sealed record A2aDecisionRequest
{
    /// <summary>The agent asked (<c>support-copilot</c>).</summary>
    public string? Agent { get; init; }

    /// <summary>The A2A method: <c>message/send</c> or <c>message/stream</c>.</summary>
    public string? Method { get; init; }

    /// <summary>SHA-256 of the JSON-RPC params as sent (<c>sha256:…</c>), kept in the audit.</summary>
    public string? MessageHash { get; init; }

    /// <summary>
    /// SHA-256 of what the message says (its parts), without its ids, which are new in every message: the same content
    /// again and again is a loop. Without it, <see cref="MessageHash"/> is compared.
    /// </summary>
    public string? ContentHash { get; init; }

    public string? RunId { get; init; }
}

/// <summary>Limits on agent-to-agent messages (P3.5). 0 means no limit.</summary>
public sealed class A2aLimitOptions
{
    public const string Section = "Gateway:A2a";

    /// <summary>Messages per minute one agent may send for one user (or itself), to all agents.</summary>
    public int RatePerMinute { get; set; } = 60;

    /// <summary>The same content from one agent to another, for one user, more than this many times in the window is a loop.</summary>
    public int LoopMaxRepeats { get; set; } = 5;
    public int LoopWindowSeconds { get; set; } = 60;

    /// <summary>Messages in one task, by every agent working on it: stops agents that keep each other busy with new words.</summary>
    public int MaxMessagesPerTask { get; set; } = 50;
}

/// <param name="Chain">The chain the asked agent will act in, itself first.</param>
public sealed record A2aDecisionResponse(string DecisionId, DecisionOutcome Decision, string Agent, IReadOnlyList<string> Chain, IReadOnlyList<Reason> Reasons,
    int? RetryAfterSeconds = null);

public sealed record A2aDecisionOutcome(int Status, A2aDecisionResponse? Response = null, string? Error = null, string? Message = null);

/// <summary>
/// The decision for one agent-to-agent message (P3.5). The caller's chain grows by the agent asked, and that chain must
/// hold as a call would: every agent registered and approved in the caller's tenant and not stopped, the caller's token
/// not revoked and bound to its key where required, an asked agent that only acts for users asked for a user, no more
/// hops than the strictest agent allows, no agent asked back, and each hop allowed by the asking agent's manifest
/// (<c>can_delegate_to</c>). Then the message counts against <see cref="A2aLimitOptions"/>, which stop loops.
/// What the asked agent then does is decided call by call, with the user's own rights. One audit record (kind
/// <c>delegation</c>); fails closed.
/// </summary>
public sealed partial class A2aGate(IRegistry registry, IKillSwitch killSwitch, IFgaAuthorizer fga, IAuditSink audit, TimeProvider clock,
    IBudgetStore budgets, ITokenRevocations? revocations = null, ILogger<A2aGate>? logger = null, IOptions<A2aLimitOptions>? limits = null,
    DecisionMetrics? metrics = null)
{
    public const string SendMethod = "message/send";
    public const string StreamMethod = "message/stream";
    private readonly A2aLimitOptions _limits = limits?.Value ?? new();

    public async Task<A2aDecisionOutcome> DecideAsync(GatewayPrincipal p, A2aDecisionRequest request, string? pep, CancellationToken ct)
    {
        if (p.PrimaryAgent is null)
            return new(403, Error: "agent_required", Message: "Only an agent can ask another agent; a plain user token is not accepted.");
        if (request.Agent is not { } target || !AgentPattern().IsMatch(target))
            return new(400, Error: "invalid_agent", Message: "agent is required: the id of the agent asked, such as support-copilot.");
        if (request.Method is not (SendMethod or StreamMethod))
            return new(400, Error: "invalid_method", Message: $"Only {SendMethod} and {StreamMethod} are decided here.");
        if (request.MessageHash is { } h && !HashPattern().IsMatch(h) || request.ContentHash is { } c && !HashPattern().IsMatch(c))
            return new(400, Error: "invalid_message_hash", Message: "messageHash and contentHash must be sha256:<64 hex>.");
        if (request.RunId is { } r && !RunPattern().IsMatch(r))
            return new(400, Error: "invalid_run", Message: "Run ids are 1-128 characters: letters, digits, '-', '_', '.', ':'.");

        var started = clock.GetTimestamp();
        // The chain the asked agent will act in: it, then everyone already in the caller's chain.
        var asked = p with { Actors = [$"agent:{target}", .. p.Actors] };
        Reason[] reasons;
        int? retryAfter = null;
        try
        {
            var refused = await CheckAsync(p, asked, target, ct);
            // Only messages that may be sent count, so refused ones can't use up a task's messages.
            if (refused is null) (refused, retryAfter) = await ChargeAsync(p, target, request, ct);
            reasons = [refused ?? new Reason("DELEGATION.ALLOWED", $"{p.PrimaryAgent} may ask agent:{target} to act for {Who(p)}.")];
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            (logger ?? NullLogger<A2aGate>.Instance).LogError(ex, "Delegation to {Agent} can't be checked; failing closed", target);
            reasons = [new Reason("DELEGATION.UNAVAILABLE", "The delegation can't be checked right now; failing closed.")];
        }
        var decision = reasons[0].Code == "DELEGATION.ALLOWED" ? DecisionOutcome.Permit : DecisionOutcome.Deny;
        metrics?.Failed(reasons);
        var id = "a2a_" + Guid.CreateVersion7().ToString("N");
        await audit.AppendAsync(new AuditRecord
        {
            DecisionId = id,
            Kind = AuditKinds.Delegation,
            Timestamp = clock.GetUtcNow(),
            Tenant = p.TenantId,
            Subject = p.Subject,
            Actors = asked.Actors,
            Tool = AuditKinds.DelegationTool,
            Resource = $"agent:{target}",
            ArgumentsHash = CanonicalJson.Hash(new Dictionary<string, JsonElement>
            {
                ["agent"] = JsonSerializer.SerializeToElement(target),
                ["method"] = JsonSerializer.SerializeToElement(request.Method),
                ["message"] = JsonSerializer.SerializeToElement(request.MessageHash ?? "")
            }),
            Decision = decision,
            Reasons = reasons,
            DurationMs = clock.GetElapsedTime(started).TotalMilliseconds,
            TraceId = System.Diagnostics.Activity.Current?.TraceId.ToString(),
            TaskId = p.TaskId,
            RunId = request.RunId,
            EnforcementPoint = pep
        }, ct);
        return new(200, new A2aDecisionResponse(id, decision, target, asked.Chain, reasons, retryAfter));
    }

    /// <summary>
    /// Counts the message against the limits, all or nothing. The task is the one the caller's token carries (signed by
    /// the STS), and it stays the same down the chain, so agents that ask each other in turn share its count.
    /// </summary>
    private async Task<(Reason? Refused, int? RetryAfter)> ChargeAsync(GatewayPrincipal p, string target, A2aDecisionRequest request, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var caller = GatewayPrincipal.IdOf(p.PrimaryAgent!);
        var prefix = Tenancy.KeyPrefix(p.TenantId);
        var counters = new List<BudgetCounter>();
        if (_limits.LoopMaxRepeats > 0 && _limits.LoopWindowSeconds > 0)
            counters.Add(BudgetStage.Sliding($"{prefix}a2aloop:{caller}:{p.Subject}:{target}:{request.ContentHash ?? request.MessageHash}", _limits.LoopWindowSeconds,
                _limits.LoopMaxRepeats, now, BudgetCodes.Loop, $"Loop detected: {caller} asked {target} the same thing more than {_limits.LoopMaxRepeats} times in {_limits.LoopWindowSeconds} seconds."));
        if (_limits.RatePerMinute > 0)
            counters.Add(BudgetStage.Sliding($"{prefix}a2arate:{caller}:{p.Subject}", 60, _limits.RatePerMinute, now, BudgetCodes.Rate,
                $"Rate limit: {caller} may send at most {_limits.RatePerMinute} messages a minute to other agents for {Who(p)}."));
        if (_limits.MaxMessagesPerTask > 0 && (p.TaskId ?? request.RunId) is { } task)
            counters.Add(new BudgetCounter($"{prefix}a2atask:{task}", BudgetCodes.Run, _limits.MaxMessagesPerTask, 1, now.AddHours(24), Refundable: false,
                Label: $"Run limit: agents may send each other at most {_limits.MaxMessagesPerTask} messages in one task."));
        if (counters.Count == 0) return (null, null);

        var result = await budgets.TryConsumeAsync(counters, now, ct);
        if (result.Exceeded is not { } over) return (null, null);
        var at = result.RetryAt ?? over.RetryAt;
        return (new Reason(over.Code, over.Label!), at is { } t ? Math.Max(1, (int)Math.Ceiling((t - now).TotalSeconds)) : null);
    }

    private async Task<Reason?> CheckAsync(GatewayPrincipal caller, GatewayPrincipal asked, string target, CancellationToken ct)
    {
        if (asked.Actors.Count > GatewayPrincipal.MaxActors)
            return new Reason("DELEGATION.TOO_DEEP", $"The chain would have more than {GatewayPrincipal.MaxActors} agents.");
        var tenantRegistry = registry.ForTenant(caller.TenantId);   // P3.9: the asked agent must be of the caller's tenant
        var chain = new List<AgentDescriptor>();
        foreach (var actor in asked.Chain)
        {
            var a = await tenantRegistry.GetAgentAsync(GatewayPrincipal.IdOf(actor), ct);
            if (a is null) return new Reason("PRINCIPAL.UNKNOWN_AGENT", $"{actor} is not registered.");
            if (a.Status != LifecycleStatus.Approved) return new Reason("PRINCIPAL.AGENT_NOT_APPROVED", $"{actor} is {a.Status}.");
            chain.Add(a);
        }
        if (await KillSwitchStage.FindAsync(killSwitch, asked, AuditKinds.DelegationTool, ct) is { } ks)
            return new Reason($"KILLSWITCH.{ks.Scope.ToString().ToUpperInvariant()}", $"Kill switch active for {ks.Scope} '{ks.Target}': {ks.Reason}");

        var callerAgent = chain[1];
        if (caller.DpopThumbprint is null && Dpop.RequiredFor(callerAgent))
            return new Reason("DPOP.REQUIRED", $"{callerAgent.Id} must use a DPoP-bound token (RFC 9449); this one is not bound to a key.");
        if (await PrincipalStage.RevokedAsync(revocations, caller, ct) is { } revoked)
            return new Reason("CONSENT.TOKEN_REVOKED", $"{caller.Subject} revoked {revoked}'s access; tokens issued before the revocation are refused.");
        if (chain[0].Autonomy == AgentAutonomy.Delegated && !caller.IsDelegated)
            return new Reason("PRINCIPAL.DELEGATION_REQUIRED", $"{target} is a delegated agent and must act on behalf of a user.");
        if (Delegation.Invalid(chain) is { } invalid) return invalid;

        var results = await fga.ForTenant(caller.TenantId).CheckAsync(Delegation.Checks(asked.Chain), FgaConsistency.HigherConsistency, ct);
        if (results.FirstOrDefault(x => x.Error is not null) is { } failed)
            return new Reason("FGA.UNAVAILABLE", $"Authorization check failed ({failed.Error}); failing closed.");
        return results.FirstOrDefault(x => !x.Allowed) is { } hop ? Delegation.NotAllowed(hop.Check) : null;
    }

    private static string Who(GatewayPrincipal p) => p.IsDelegated ? p.Subject : "itself";

    [GeneratedRegex("^[a-z][a-z0-9-]{1,62}$")]
    private static partial Regex AgentPattern();

    [GeneratedRegex("^sha256:[0-9a-f]{64}$")]
    private static partial Regex HashPattern();

    [GeneratedRegex(@"^[A-Za-z0-9_\-.:]{1,128}$")]
    private static partial Regex RunPattern();
}
