using System.Text.Json;
using System.Text.RegularExpressions;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace DecisionGateway.Decision.Engine;

/// <summary>What the A2A proxy asks (P3.5): may the caller ask <see cref="Agent"/> to act for it, with this message?</summary>
public sealed record A2aDecisionRequest
{
    /// <summary>The agent asked (<c>support-copilot</c>).</summary>
    public string? Agent { get; init; }

    /// <summary>The A2A method: <c>message/send</c>.</summary>
    public string? Method { get; init; }

    /// <summary>SHA-256 of the JSON-RPC params as sent (<c>sha256:…</c>), kept in the audit.</summary>
    public string? MessageHash { get; init; }

    public string? RunId { get; init; }
}

/// <param name="Chain">The chain the asked agent will act in, itself first.</param>
public sealed record A2aDecisionResponse(string DecisionId, DecisionOutcome Decision, string Agent, IReadOnlyList<string> Chain, IReadOnlyList<Reason> Reasons);

public sealed record A2aDecisionOutcome(int Status, A2aDecisionResponse? Response = null, string? Error = null, string? Message = null);

/// <summary>
/// The decision for one agent-to-agent message (P3.5). The caller's chain grows by the agent asked, and that chain must
/// hold as a call would: every agent registered and approved in the caller's tenant and not stopped, the caller's token
/// not revoked and bound to its key where required, an asked agent that only acts for users asked for a user, no more
/// hops than the strictest agent allows, and each hop allowed by the asking agent's manifest (<c>can_delegate_to</c>).
/// What the asked agent then does is decided call by call, with the user's own rights. One audit record (kind
/// <c>delegation</c>); fails closed.
/// </summary>
public sealed partial class A2aGate(IRegistry registry, IKillSwitch killSwitch, IFgaAuthorizer fga, IAuditSink audit, TimeProvider clock,
    ITokenRevocations? revocations = null, ILogger<A2aGate>? logger = null)
{
    public const string SendMethod = "message/send";

    public async Task<A2aDecisionOutcome> DecideAsync(GatewayPrincipal p, A2aDecisionRequest request, string? pep, CancellationToken ct)
    {
        if (p.PrimaryAgent is null)
            return new(403, Error: "agent_required", Message: "Only an agent can ask another agent; a plain user token is not accepted.");
        if (request.Agent is not { } target || !AgentPattern().IsMatch(target))
            return new(400, Error: "invalid_agent", Message: "agent is required: the id of the agent asked, such as support-copilot.");
        if (request.Method != SendMethod)
            return new(400, Error: "invalid_method", Message: $"Only {SendMethod} is decided here.");
        if (request.MessageHash is { } h && !HashPattern().IsMatch(h))
            return new(400, Error: "invalid_message_hash", Message: "messageHash must be sha256:<64 hex>.");
        if (request.RunId is { } r && !RunPattern().IsMatch(r))
            return new(400, Error: "invalid_run", Message: "Run ids are 1-128 characters: letters, digits, '-', '_', '.', ':'.");

        var started = clock.GetTimestamp();
        // The chain the asked agent will act in: it, then everyone already in the caller's chain.
        var asked = p with { Actors = [$"agent:{target}", .. p.Actors] };
        Reason[] reasons;
        try { reasons = await CheckAsync(p, asked, target, ct) is { } refused ? [refused] : [new Reason("DELEGATION.ALLOWED", $"{p.PrimaryAgent} may ask agent:{target} to act for {Who(p)}.")]; }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            (logger ?? NullLogger<A2aGate>.Instance).LogError(ex, "Delegation to {Agent} can't be checked; failing closed", target);
            reasons = [new Reason("DELEGATION.UNAVAILABLE", "The delegation can't be checked right now; failing closed.")];
        }
        var decision = reasons[0].Code == "DELEGATION.ALLOWED" ? DecisionOutcome.Permit : DecisionOutcome.Deny;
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
        return new(200, new A2aDecisionResponse(id, decision, target, asked.Chain, reasons));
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
        if (Delegation.TooDeep(chain) is { } deep) return deep;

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
