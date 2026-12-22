using DecisionGateway.Abstractions;

namespace DecisionGateway.Decision.Engine;

/// <summary>
/// Delegation rules for chains of agents (P3.5). In <c>act = [B, A]</c>, A asked B to act for it: A's manifest must list
/// B (<c>agent:b can_delegate_to agent:a</c> in OpenFGA), and the chain may have no more hops than the smallest
/// <see cref="AgentDescriptor.MaxDelegationDepth"/> of its agents. A single agent has no hops and needs neither.
/// </summary>
public static class Delegation
{
    public const string Relation = "can_delegate_to";

    /// <summary>Each hop of the chain, the agent acting now first: (who acts, who asked it).</summary>
    public static IEnumerable<(string Delegate, string Asker)> Hops(IReadOnlyList<string> chain)
    {
        for (var i = 0; i + 1 < chain.Count; i++) yield return (chain[i], chain[i + 1]);
    }

    /// <summary>One OpenFGA check per hop.</summary>
    public static List<FgaCheck> Checks(IReadOnlyList<string> chain, bool cacheable = false) =>
        [.. Hops(chain).Select(h => new FgaCheck(h.Delegate, Relation, h.Asker, Cacheable: cacheable))];

    public static bool IsDelegationCheck(FgaCheck c) => c.Relation == Relation && c.Object.StartsWith("agent:", StringComparison.Ordinal);

    /// <summary>Why the chain is too long for one of its agents, or null.</summary>
    public static Reason? TooDeep(IReadOnlyList<AgentDescriptor> chain)
    {
        var hops = chain.Count - 1;
        if (hops <= 0) return null;
        var strictest = chain.MinBy(a => a.MaxDelegationDepth ?? AgentDescriptor.DefaultMaxDelegationDepth)!;
        var limit = strictest.MaxDelegationDepth ?? AgentDescriptor.DefaultMaxDelegationDepth;
        return hops <= limit ? null
            : new Reason("DELEGATION.TOO_DEEP", $"The chain has {hops} hops; {strictest.Id} allows at most {limit}.");
    }

    /// <summary>
    /// Why the chain names an agent twice, or null (P3.5): an agent asked back, directly or through others, is how two
    /// agents keep each other busy for ever.
    /// </summary>
    public static Reason? Cycle(IReadOnlyList<AgentDescriptor> chain) =>
        chain.GroupBy(a => a.Id, StringComparer.Ordinal).FirstOrDefault(g => g.Count() > 1) is { } twice
            ? new Reason("DELEGATION.CYCLE", $"{twice.Key} is already in the chain; an agent can't be asked back.")
            : null;

    /// <summary>Why the chain can't stand, whoever may ask whom: too long, or an agent in it twice.</summary>
    public static Reason? Invalid(IReadOnlyList<AgentDescriptor> chain) => TooDeep(chain) ?? Cycle(chain);

    public static Reason NotAllowed(FgaCheck c) =>
        new("DELEGATION.NOT_ALLOWED", $"{c.Object} may not ask {c.User} to act for it (no {Relation}).");
}
