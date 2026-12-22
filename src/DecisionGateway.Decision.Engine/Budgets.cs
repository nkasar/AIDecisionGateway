using System.Globalization;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Logging;

namespace DecisionGateway.Decision.Engine;

/// <summary>
/// Stage 7: rate limits, quotas, cost budgets, run limits and loop detection (P2.4). Every counter a call touches is
/// checked and charged in one atomic step. Rate and loop counters count every attempt that gets this far; quota,
/// cost and run-call counters are given back when the call ends up not permitted (denied later, or waiting for approval).
/// In a chain of agents every agent's own limits count the call (P3.5), so none gets past its budget by asking another.
/// If the budget store fails, tier 0–1 tools fall back to a limiter local to this node, and tier 2–3 tools fail closed.
/// </summary>
public sealed class BudgetStage(IBudgetStore store, ILogger<BudgetStage> logger, DecisionMetrics? metrics = null, InMemoryBudgetStore? fallback = null,
    IOwnerAlerts? alerts = null, IRiskCounters? once = null, Microsoft.Extensions.Options.IOptions<TenantLimitOptions>? tenantLimits = null) : IDecisionStage
{
    /// <summary>Share of a limit at which the agent's owner is warned (metric, log and email), once per window.</summary>
    public const double SoftLimitShare = 0.8;

    private const long MicroUsd = 1_000_000;
    private const int RunStateHours = 24;
    private readonly InMemoryBudgetStore _local = fallback ?? new();

    public string Name => "Budget";
    public int Order => 700;

    public async ValueTask<StageResult> EvaluateAsync(DecisionContext ctx, CancellationToken ct)
    {
        var counters = BuildCounters(ctx, tenantLimits?.Value.For(ctx.Principal.TenantId));
        if (counters.Count == 0) return StageResult.Ok("no limits apply");

        var active = store;
        BudgetResult result;
        try
        {
            result = await store.TryConsumeAsync(counters, ctx.Now, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            if (ctx.Tool!.RiskTier >= 2)
            {
                logger.LogError(ex, "Budget store failed; failing closed for tier {Tier} tool {Tool}", ctx.Tool.RiskTier, ctx.Tool.Id);
                return StageResult.Deny(BudgetCodes.Unavailable, "Limits can't be checked right now; failing closed for a tier 2+ tool.");
            }
            logger.LogWarning(ex, "Budget store failed; using this node's local limiter for {Tool}", ctx.Tool.Id);
            active = _local;
            result = await _local.TryConsumeAsync(counters, ctx.Now, ct);
        }

        if (result.Exceeded is { } over)
        {
            ctx.RetryAt = result.RetryAt ?? over.RetryAt;
            metrics?.BudgetRefused(over.Code, ctx.Tool!, OwnerOf(over, ctx));
            return StageResult.Deny(over.Code, over.Label ?? $"Limit reached ({over.Code}).");
        }

        var refundable = counters.Where(c => c.Refundable).ToArray();
        if (refundable.Length > 0)
            ctx.BudgetRefund = token => active.ReleaseAsync(refundable, token);

        for (var i = 0; i < counters.Count; i++)
        {
            var c = counters[i];
            if (c.Kind == CounterKind.Deadline || c.Limit <= 0) continue;
            var threshold = c.Limit * SoftLimitShare;
            var used = result.Used[i];
            if (used - c.Amount < threshold && used >= threshold)
            {
                var limited = OwnerOf(c, ctx);
                metrics?.BudgetSoftLimit(c.Code, ctx.Tool!, limited);
                logger.LogWarning("Soft limit: {Code} at {Used} of {Limit} for {Agent} (owner {Owner}) on {Tool}: {What}",
                    c.Code, used, c.Limit, limited?.Id, limited?.Owner, ctx.Tool!.Id, c.Label);
                await AlertOwnerAsync(ctx, c, used, ct);
            }
        }
        return StageResult.Ok($"{counters.Count} limits checked");
    }

    /// <summary>The agent a counter limits: the one calling, or another in its chain.</summary>
    private static AgentDescriptor? OwnerOf(BudgetCounter c, DecisionContext ctx) =>
        c.Agent is null ? ctx.Agent : ctx.Chain.FirstOrDefault(a => a.Id == c.Agent) ?? ctx.Agent;

    /// <summary>
    /// Emails the agent's owner that a limit is at 80% (P3.6, carried over from P2.4). Once per counter and window: a
    /// sliding rate limit crosses 80% again and again, so its alert is held for an hour.
    /// </summary>
    private async ValueTask AlertOwnerAsync(DecisionContext ctx, BudgetCounter c, long used, CancellationToken ct)
    {
        if (alerts is null || OwnerOf(c, ctx) is not { } agent) return;
        var hold = c.Kind == CounterKind.Sliding ? TimeSpan.FromHours(1) : (c.ExpiresAt - ctx.Now) + TimeSpan.FromMinutes(1);
        try
        {
            if (once is not null && !await once.FirstTimeAsync("soft:" + c.Key, hold < TimeSpan.FromMinutes(1) ? TimeSpan.FromMinutes(1) : hold, ct)) return;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Could not check whether the owner of {Agent} was already alerted; not alerting", agent.Id);
            return;
        }
        var shown = c.Code == BudgetCodes.Cost ? $"{used / (decimal)MicroUsd:0.00} of {c.Limit / (decimal)MicroUsd:0.00} USD" : $"{used} of {c.Limit}";
        alerts.Send(new OwnerAlert(agent.Owner, agent.Id, "soft_limit",
            $"{agent.Id} is at {SoftLimitShare:P0} of a limit ({c.Code})",
            $"""
            {agent.Id} has used {shown} ({c.Code}) on {ctx.Tool!.Id}.
            {c.Label}

            Calls are refused once the limit is reached. Raise the limit in the agent's or tool's manifest if this is expected.
            """));
    }

    /// <summary>
    /// The counters for one call, from the tool's effective limits, the agent's limits and the tenant's. Keys start
    /// with the tenant (<see cref="Tenancy.KeyPrefix"/>, P3.9), so agents and users with the same names in two tenants
    /// never share a counter.
    /// </summary>
    internal static List<BudgetCounter> BuildCounters(DecisionContext ctx, TenantLimits? tenantLimits = null)
    {
        var prefix = Tenancy.KeyPrefix(ctx.Principal.TenantId);
        return [.. Counters(ctx, tenantLimits).Select(c => c with { Key = prefix + c.Key })];
    }

    private static List<BudgetCounter> Counters(DecisionContext ctx, TenantLimits? tenantLimits)
    {
        var list = new List<BudgetCounter>();
        if (ctx.Tool is not { } tool || ctx.Agent is not { } agentDescriptor) return list;
        var limits = ToolLimits.Effective(tool);
        var now = ctx.Now;
        var agent = agentDescriptor.Id;
        var subject = ctx.Principal.Subject;
        var who = ctx.Principal.IsDelegated ? $"{agent} for {subject}" : agent;
        var run = ctx.Request.RunId ?? ctx.Principal.TaskId;
        var day = now.UtcDateTime.Date;
        var endOfDay = new DateTimeOffset(day.AddDays(1), TimeSpan.Zero);
        var month = new DateTimeOffset(day.Year, day.Month, 1, 0, 0, 0, TimeSpan.Zero);
        var dayKey = day.ToString("yyyyMMdd", CultureInfo.InvariantCulture);
        var monthKey = day.ToString("yyyyMM", CultureInfo.InvariantCulture);

        if (limits.RatePerMinute is > 0 and var rate)
            list.Add(Sliding($"rate:{tool.Id}:{agent}:{subject}", 60, rate, now, BudgetCodes.Rate,
                $"Rate limit: {who} may call {tool.Id} at most {rate} times a minute."));
        if (tenantLimits?.RatePerMinute is > 0 and var tenantRate)
            list.Add(Sliding("trate", 60, tenantRate, now, BudgetCodes.Rate,
                $"Rate limit: the agents of tenant {ctx.Principal.TenantId} may make at most {tenantRate} tool calls a minute."));
        if (limits.LoopMaxRepeats is > 0 and var repeats && limits.LoopWindowSeconds is > 0 and var window)
            list.Add(Sliding($"loop:{agent}:{subject}:{tool.Id}:{CanonicalJson.Hash(ctx.Request.Arguments)}", window, repeats, now, BudgetCodes.Loop,
                $"Loop detected: {who} made the same {tool.Id} call more than {repeats} times in {window} seconds."));
        if (limits.DailyQuota is > 0 and var daily)
            list.Add(new BudgetCounter($"qd:{tool.Id}:{subject}:{dayKey}", BudgetCodes.Quota, daily, 1, endOfDay, Refundable: true,
                Label: $"Daily quota: {subject} may use {tool.Id} {daily} times a day (UTC).") { RetryAt = endOfDay });
        if (limits.MonthlyQuota is > 0 and var monthly)
            list.Add(new BudgetCounter($"qm:{tool.Id}:{subject}:{monthKey}", BudgetCodes.Quota, monthly, 1, month.AddMonths(1), Refundable: true,
                Label: $"Monthly quota: {subject} may use {tool.Id} {monthly} times a month.") { RetryAt = month.AddMonths(1) });

        var cost = (long)Math.Round((limits.CostUsd ?? 0) * MicroUsd);
        AgentCounters(agentDescriptor, run is null ? [] : [run]);
        if (cost > 0 && tenantLimits?.CostPerDayUsd is > 0 and var tenantPerDay)
            list.Add(new BudgetCounter($"tcday:{dayKey}", BudgetCodes.Cost, (long)(tenantPerDay * MicroUsd), cost, endOfDay, Refundable: true,
                Label: $"Cost budget: the agents of tenant {ctx.Principal.TenantId} may spend {Usd(tenantPerDay)} a day; this call costs {Usd(limits.CostUsd!.Value)}.") { RetryAt = endOfDay });

        // P3.5: the agents that asked, each with its own limits. The call counts to the task their tokens carry (signed by
        // the STS) as well as to the run the calling agent names, so naming another run doesn't start a new budget.
        var runs = new[] { ctx.Principal.TaskId, ctx.Request.RunId }.OfType<string>().Distinct(StringComparer.Ordinal).ToArray();
        foreach (var asker in ctx.Chain.Skip(1).DistinctBy(a => a.Id).Where(a => a.Id != agent))
        {
            var from = list.Count;
            AgentCounters(asker, runs);
            for (var i = from; i < list.Count; i++) list[i] = list[i] with { Agent = asker.Id };
        }
        return list;

        void AgentCounters(AgentDescriptor a, string[] inRuns)
        {
            if (a.Limits is not { } own) return;
            var callCost = cost > 0 ? $"this call costs {Usd(limits.CostUsd!.Value)}" : "";
            if (own.RatePerMinute is > 0 and var agentRate)
                list.Add(Sliding($"arate:{a.Id}", 60, agentRate, now, BudgetCodes.Rate,
                    $"Rate limit: {a.Id} may make at most {agentRate} tool calls a minute."));
            if (cost > 0 && own.CostPerDayUsd is > 0 and var perDay)
                list.Add(new BudgetCounter($"cday:{a.Id}:{dayKey}", BudgetCodes.Cost, (long)(perDay * MicroUsd), cost, endOfDay, Refundable: true,
                    Label: $"Cost budget: {a.Id} may spend {Usd(perDay)} a day; {callCost}.") { RetryAt = endOfDay });
            foreach (var r in inRuns) RunCounters(a.Id, own, r, callCost);
        }

        void RunCounters(string id, AgentLimits own, string r, string callCost)
        {
            var runExpires = now.AddHours(RunStateHours);
            if (cost > 0 && own.CostPerRunUsd is > 0 and var perRun)
                list.Add(new BudgetCounter($"crun:{id}:{r}", BudgetCodes.Cost, (long)(perRun * MicroUsd), cost, runExpires, Refundable: true,
                    Label: $"Cost budget: {id} may spend {Usd(perRun)} in one run; {callCost}."));
            if (own.MaxCallsPerRun is > 0 and var calls)
                list.Add(new BudgetCounter($"rcalls:{id}:{r}", BudgetCodes.Run, calls, 1, runExpires, Refundable: true,
                    Label: $"Run limit: {id} may make {calls} tool calls in one run."));
            if (own.MaxRunMinutes is > 0 and var minutes)
                list.Add(new BudgetCounter($"rstart:{id}:{r}", BudgetCodes.Run, minutes * 60_000L, 0, runExpires.AddMinutes(minutes), Refundable: false,
                    CounterKind.Deadline, Label: $"Run limit: a run of {id} may last {minutes} minutes."));
        }
    }

    /// <summary>
    /// An exact sliding window: the calls of the last <paramref name="windowSeconds"/>, kept as a log. (Estimating it
    /// from two fixed windows lets a burst just before a window boundary and its repeat just after it through.)
    /// </summary>
    internal static BudgetCounter Sliding(string key, int windowSeconds, long limit, DateTimeOffset now, string code, string label)
    {
        var window = TimeSpan.FromSeconds(windowSeconds);
        return new BudgetCounter($"{key}:s", code, limit, 1, now + window, Refundable: false, CounterKind.Sliding,
            WindowMs: (long)window.TotalMilliseconds, Label: label) { RetryAt = now + window };
    }

    private static string Usd(decimal v) => v.ToString("0.00##", CultureInfo.InvariantCulture) + " USD";
}

/// <summary>Budget counters in this process: for tests, single-node runs, and the fail-open fallback of tier 0–1 tools.</summary>
public sealed class InMemoryBudgetStore : IBudgetStore
{
    private readonly Dictionary<string, (long Value, DateTimeOffset Expires)> _counters = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Queue<long>> _logs = new(StringComparer.Ordinal);
    private readonly Lock _gate = new();
    private DateTimeOffset _lastSweep;

    public ValueTask<BudgetResult> TryConsumeAsync(IReadOnlyList<BudgetCounter> counters, DateTimeOffset now, CancellationToken ct = default)
    {
        lock (_gate)
        {
            Sweep(now);
            var used = new long[counters.Count];
            for (var i = 0; i < counters.Count; i++)
            {
                var c = counters[i];
                if (c.Kind == CounterKind.Deadline)
                {
                    var start = Get(c.Key, now) is var s and > 0 ? s : now.ToUnixTimeMilliseconds();
                    var elapsed = now.ToUnixTimeMilliseconds() - start;
                    if (elapsed > c.Limit) return ValueTask.FromResult(new BudgetResult(c, used));
                    used[i] = elapsed;
                    continue;
                }
                if (c.Kind == CounterKind.Sliding)
                {
                    var log = Trimmed(c, now);
                    if (log.Count + 1 > c.Limit)
                        return ValueTask.FromResult(new BudgetResult(c, used,
                            log.Count > 0 ? DateTimeOffset.FromUnixTimeMilliseconds(log.Peek() + c.WindowMs) : null));
                    used[i] = log.Count + 1;
                    continue;
                }
                var current = Get(c.Key, now);
                if (current + c.Amount > c.Limit) return ValueTask.FromResult(new BudgetResult(c, used));
                used[i] = current + c.Amount;
            }
            foreach (var c in counters)
            {
                if (c.Kind == CounterKind.Deadline)
                    _counters[c.Key] = (Get(c.Key, now) is var s and > 0 ? s : now.ToUnixTimeMilliseconds(), c.ExpiresAt);
                else if (c.Kind == CounterKind.Sliding)
                    Trimmed(c, now).Enqueue(now.ToUnixTimeMilliseconds());
                else
                    _counters[c.Key] = (Get(c.Key, now) + c.Amount, c.ExpiresAt);
            }
            return ValueTask.FromResult(new BudgetResult(null, used));
        }
    }

    public ValueTask ReleaseAsync(IReadOnlyList<BudgetCounter> counters, CancellationToken ct = default)
    {
        lock (_gate)
        {
            foreach (var c in counters)
            {
                if (!c.Refundable || c.Kind != CounterKind.Window) continue;
                if (_counters.TryGetValue(c.Key, out var e)) _counters[c.Key] = (Math.Max(0, e.Value - c.Amount), e.Expires);
            }
        }
        return ValueTask.CompletedTask;
    }

    /// <summary>The counter's log without the calls that have left its window.</summary>
    private Queue<long> Trimmed(BudgetCounter c, DateTimeOffset now)
    {
        if (!_logs.TryGetValue(c.Key, out var log)) _logs[c.Key] = log = new Queue<long>();
        var from = now.ToUnixTimeMilliseconds() - c.WindowMs;
        while (log.Count > 0 && log.Peek() <= from) log.Dequeue();
        return log;
    }

    private long Get(string key, DateTimeOffset now) =>
        _counters.TryGetValue(key, out var e) && e.Expires > now ? e.Value : 0;

    private void Sweep(DateTimeOffset now)
    {
        if (now - _lastSweep < TimeSpan.FromMinutes(1)) return;
        _lastSweep = now;
        foreach (var key in _counters.Where(kv => kv.Value.Expires <= now).Select(kv => kv.Key).ToList()) _counters.Remove(key);
        // A log's newest entry is its last; once that is older than any window in use (a day), nothing in it counts.
        var day = now.ToUnixTimeMilliseconds() - (long)TimeSpan.FromDays(1).TotalMilliseconds;
        foreach (var key in _logs.Where(kv => kv.Value.Count == 0 || kv.Value.Last() <= day).Select(kv => kv.Key).ToList()) _logs.Remove(key);
    }
}
