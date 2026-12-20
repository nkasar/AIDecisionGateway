using System.Globalization;
using System.Text.Json;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Logging;

namespace DecisionGateway.Decision.Engine;

/// <summary>
/// Argument rules with a <see cref="ArgumentRule.MaxTotal"/> (P3.10): what one user's permitted calls to a tool add up to
/// on one resource within the rule's hours, so a payment can't avoid its approval by being split into smaller ones.
/// <para>
/// The total is per user, not per agent or currency: changing either would otherwise start it again. A call is added before
/// it is decided and taken out again if it ends up not permitted, so of two payments at the same moment the second sees
/// the first. A permitted call counts even if the tool then fails or it repeats an earlier one: the gateway can't tell.
/// </para>
/// Fails closed, whatever the tool's tier.
/// </summary>
public sealed class TotalsStage(ITotalStore store, ILogger<TotalsStage> logger) : IDecisionStage
{
    private const decimal Units = 1_000_000;   // totals are kept in whole millionths

    public string Name => "Totals";
    public int Order => 750;   // after Budget, before ApprovalCheck: a grant can satisfy it

    public async ValueTask<StageResult> EvaluateAsync(DecisionContext ctx, CancellationToken ct)
    {
        StageResult? escalation = null;
        foreach (var rule in ctx.Tool!.ArgumentRules)
        {
            if (rule.MaxTotal is not { } max || !ctx.Request.Arguments.TryGetValue(rule.Argument, out var value)) continue;
            if (value.ValueKind != JsonValueKind.Number || !value.TryGetDecimal(out var amount) || amount < 0 || amount > long.MaxValue / Units / 1000)
                return StageResult.Deny("ARGUMENT.RULE_VIOLATION", $"'{rule.Argument}' must be a number that can be added up.");

            var subject = ctx.Principal.Subject;
            var entry = new TotalEntry(
                $"{Tenancy.KeyPrefix(ctx.Principal.TenantId)}total:{ctx.Tool.Id}:{rule.Argument}:{rule.EffectiveTotalHours}:{subject}:{ctx.ResourceObject}",
                Guid.NewGuid().ToString("N"), (long)Math.Ceiling(amount * Units), TimeSpan.FromHours(rule.EffectiveTotalHours));
            TakeBackIfNotPermitted(ctx, entry);
            decimal total;
            try
            {
                total = await store.AddAsync(entry, ctx.Now, ct) / Units;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogError(ex, "Could not add up {Argument} for {Tool}; failing closed", rule.Argument, ctx.Tool.Id);
                return StageResult.Deny(BudgetCodes.Unavailable, "Totals can't be checked right now; failing closed.");
            }
            if (total <= max) continue;

            var before = total - amount;
            var what = string.Create(CultureInfo.InvariantCulture,
                $"{subject} already has {before:0.######}{(ctx.ResourceObject is { } on ? $" on {on}" : "")} in the last {rule.EffectiveTotalHours} hours; with this call it would be {total:0.######}, over {max:0.######}.");
            var message = rule.Message is { } m ? $"{m} {what}" : what;
            if (rule.OnViolation == RuleViolation.Deny) return StageResult.Deny("ARGUMENT.TOTAL_EXCEEDED", message);
            // The first call is over the limit by itself and already waits for approval: nothing to add.
            if (before <= 0 && ctx.EscalationKinds.Contains(DecisionOutcome.RequireApproval)) continue;
            escalation ??= new StageResult.EscalateResult(DecisionOutcome.RequireApproval, new Reason("ARGUMENT.TOTAL_APPROVAL_REQUIRED", message));
        }
        return escalation ?? StageResult.Continue;
    }

    private void TakeBackIfNotPermitted(DecisionContext ctx, TotalEntry entry)
    {
        var earlier = ctx.BudgetRefund;
        ctx.BudgetRefund = async ct =>
        {
            try { await store.RemoveAsync(entry, ct); }
            finally { if (earlier is not null) await earlier(ct); }
        };
    }
}

/// <summary>Totals in this process: for tests and single-node runs.</summary>
public sealed class InMemoryTotalStore : ITotalStore
{
    private readonly Dictionary<string, List<(string Id, long Units, DateTimeOffset Until)>> _entries = new(StringComparer.Ordinal);
    private readonly Lock _gate = new();
    private DateTimeOffset _lastSweep;

    public ValueTask<long> AddAsync(TotalEntry entry, DateTimeOffset now, CancellationToken ct = default)
    {
        lock (_gate)
        {
            if (now - _lastSweep > TimeSpan.FromMinutes(1))
            {
                _lastSweep = now;
                foreach (var key in _entries.Where(e => e.Value.TrueForAll(x => x.Until <= now)).Select(e => e.Key).ToList()) _entries.Remove(key);
            }
            if (!_entries.TryGetValue(entry.Key, out var list)) _entries[entry.Key] = list = [];
            list.RemoveAll(x => x.Until <= now);
            list.Add((entry.Id, entry.Units, now + entry.Window));
            return ValueTask.FromResult(list.Sum(x => x.Units));
        }
    }

    public ValueTask RemoveAsync(TotalEntry entry, CancellationToken ct = default)
    {
        lock (_gate)
        {
            if (_entries.TryGetValue(entry.Key, out var list)) list.RemoveAll(x => x.Id == entry.Id);
        }
        return ValueTask.CompletedTask;
    }
}
