using DecisionGateway.Abstractions;

namespace DecisionGateway.Decision.Engine;

/// <summary>
/// Which tools a caller should be shown (e.g. in an MCP <c>tools/list</c>), so agents are never offered tools
/// they can't use. Checks everything that doesn't depend on call arguments: kill switch, lifecycle, agent tier,
/// scopes, agent and user grants, and revoked tokens. Per-call checks (resource, argument rules) still run on each call.
/// Shadow-mode tools stay visible because their calls go through.
/// <para>
/// The user's consent is not checked: a tool the user hasn't allowed yet is still offered, so the agent can call it and
/// the call can ask the user (RequireConsent, P2.6) instead of the tool silently never appearing.
/// </para>
/// </summary>
public sealed class ToolVisibility(IRegistry registry, IKillSwitch killSwitch, IFgaAuthorizer fga, TimeProvider clock,
    ITokenRevocations? revocations = null)
{
    public async Task<IReadOnlyList<string>> VisibleToolsAsync(GatewayPrincipal p, CancellationToken ct)
    {
        var tenantRegistry = registry.ForTenant(p.TenantId);   // P3.9: the caller's tenant's agents and tools only
        if (p.PrimaryAgent is null) return [];
        var chain = new List<AgentDescriptor>();   // each agent in it limits what is offered, as on a call (P3.10)
        foreach (var actor in p.Chain)
        {
            if (await tenantRegistry.GetAgentAsync(GatewayPrincipal.IdOf(actor), ct) is not { Status: LifecycleStatus.Approved } a) return [];
            chain.Add(a);
        }
        var agent = chain[0];
        if (agent.Autonomy == AgentAutonomy.Delegated && !p.IsDelegated) return [];
        if (Delegation.Invalid(chain) is not null) return [];   // P3.5; the hops' rules are in BuildChecks
        // Revocations unreadable (P3.7): list as usual; each call is still decided, and tier 2+ calls fail closed.
        try { if (await PrincipalStage.RevokedAsync(revocations, p, ct) is not null) return []; }
        catch (Exception ex) when (ex is not OperationCanceledException) { }

        var candidates = new List<ToolDescriptor>();
        foreach (var tool in await tenantRegistry.ListToolsAsync(ct))
        {
            if (tool.Status != LifecycleStatus.Approved || chain.Any(a => a.RiskTier < tool.RiskTier)) continue;
            if (!tool.RequiredScopes.All(p.Scopes.Contains)) continue;
            try { if (await KillSwitchStage.FindAsync(killSwitch, p, tool.Id, ct) is not null) continue; }
            catch (KillSwitchUnavailableException) { return []; }   // every call would be refused
            candidates.Add(tool);
        }
        if (candidates.Count == 0) return [];

        // One batch for every grant check; a check that errors hides the tool (fail closed).
        var now = clock.GetUtcNow();
        var perTool = candidates.ToDictionary(t => t.Id, t => RelationshipStage.BuildChecks(new DecisionContext
        {
            Request = new DecisionRequest { Tool = t.Id },
            Principal = p,
            Now = now,
            Tool = t,
            Agent = agent,
            Chain = chain
        }, includeConsent: false));
        var all = perTool.Values.SelectMany(c => c).DistinctBy(c => c.ToString()).ToList();
        var results = (await fga.ForTenant(p.TenantId).CheckAsync(all, FgaConsistency.MinimizeLatency, ct))
            .ToDictionary(r => r.Check.ToString(), r => r.Allowed && r.Error is null);

        return candidates
            .Where(t => t.Enforcement == EnforcementMode.Shadow || chain.All(a => a.Enforcement == EnforcementMode.Shadow)
                        || perTool[t.Id].All(c => results.GetValueOrDefault(c.ToString())))
            .Select(t => t.Id)
            .ToList();
    }
}
