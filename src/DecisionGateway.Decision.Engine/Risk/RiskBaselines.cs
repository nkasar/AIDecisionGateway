using System.Collections.Frozen;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Decision.Engine.Risk;

/// <summary>
/// The agents' baselines (P3.6), recomputed from the audit by <see cref="RiskBaselineRefresher"/>. Each replica keeps
/// its own copy; they are computed from the same audit, so they agree to within one refresh.
/// </summary>
public sealed class RiskBaselines(IOptions<RiskOptions> options)
{
    private volatile FrozenDictionary<string, AgentBaseline> _byAgent = FrozenDictionary<string, AgentBaseline>.Empty;

    public DateTimeOffset? RefreshedAt { get; private set; }

    /// <summary>The agent's baseline in its tenant (P3.9).</summary>
    public AgentBaseline? Get(string tenant, string agent) => _byAgent.GetValueOrDefault(Key(tenant, agent));

    public AgentBaseline? Get(string agent) => Get(Tenancy.Default, agent);

    private static string Key(string tenant, string agent) => tenant + "|" + agent;

    public IReadOnlyCollection<AgentBaseline> All => _byAgent.Values;

    /// <summary>Enough history to compare with: the signals that need a baseline stay quiet until then.</summary>
    public bool IsReady(AgentBaseline? b) =>
        b is not null && b.Calls >= options.Value.MinBaselineCalls && b.ActiveDays >= options.Value.MinBaselineDays;

    public void Replace(IEnumerable<AgentBaseline> baselines, DateTimeOffset at)
    {
        _byAgent = baselines.ToFrozenDictionary(b => Key(b.Tenant, b.Agent), StringComparer.Ordinal);
        RefreshedAt = at;
    }
}

/// <summary>Recomputes the baselines from the audit every <see cref="RiskOptions.BaselineRefresh"/>.</summary>
public sealed class RiskBaselineRefresher(RiskBaselines baselines, IAuditStatistics statistics, IOptions<RiskOptions> options,
    TimeProvider clock, ILogger<RiskBaselineRefresher> logger) : BackgroundService
{
    public async Task RefreshAsync(CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var list = await statistics.BaselinesAsync(now.AddDays(-options.Value.BaselineDays), now, ct);
        baselines.Replace(list, now);
        logger.LogInformation("Risk baselines refreshed: {Agents} agents ({Ready} with enough history)",
            list.Count, list.Count(baselines.IsReady));
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!options.Value.Enabled) return;
        var pause = TimeSpan.FromSeconds(10); // first attempt soon after start; the audit store may still be starting
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(pause, clock, stoppingToken);
                await RefreshAsync(stoppingToken);
                pause = options.Value.BaselineRefresh;
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { return; }
            catch (Exception ex)
            {
                // Keep the last baselines; signals that need one stay as they were.
                logger.LogWarning(ex, "Could not refresh the risk baselines; keeping the previous ones");
                pause = TimeSpan.FromMinutes(1);
            }
        }
    }
}
