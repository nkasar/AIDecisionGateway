using DecisionGateway.Abstractions;
using Npgsql;

namespace DecisionGateway.Infrastructure.Audit;

/// <summary>
/// Agent baselines (P3.6) from audit records: permitted decisions only (what the agent was allowed to do is what is
/// usual for it), with agent ids without the <c>agent:</c> prefix, as the registry has them.
/// </summary>
public static class AuditBaselines
{
    public static bool Counts(AuditRecord r) =>
        r.Kind is null && r.DecisionId.StartsWith("dec_", StringComparison.Ordinal)
        && r.Decision is DecisionOutcome.Permit or DecisionOutcome.PermitWithObligations && AuditKinds.AgentOf(r) is not null;

    public static string Bare(string agent) => agent.StartsWith("agent:", StringComparison.Ordinal) ? agent[6..] : agent;

    public static IReadOnlyList<AgentBaseline> From(IEnumerable<AuditRecord> records, DateTimeOffset from, DateTimeOffset to) =>
    [
        .. records.Where(r => r.Timestamp >= from && r.Timestamp < to && Counts(r))
            .GroupBy(r => (r.Tenant, Agent: Bare(AuditKinds.AgentOf(r)!)))
            .Select(g =>
            {
                var hours = new long[24];
                foreach (var r in g) hours[r.Timestamp.UtcDateTime.Hour]++;
                var perMinute = g.GroupBy(r => r.Timestamp.ToUnixTimeSeconds() / 60).Select(m => (double)m.Count()).ToArray();
                return new AgentBaseline
                {
                    Agent = g.Key.Agent, Tenant = g.Key.Tenant, From = from, To = to,
                    Calls = g.LongCount(),
                    ActiveDays = g.Select(r => r.Timestamp.UtcDateTime.Date).Distinct().Count(),
                    Tools = g.GroupBy(r => r.Tool).ToDictionary(t => t.Key, t => t.LongCount(), StringComparer.Ordinal),
                    Hours = hours,
                    PeakPerMinute = Percentile(perMinute, 0.95),
                    Amounts = g.Where(r => r.Risk?.Amount is not null).GroupBy(r => r.Tool).ToDictionary(t => t.Key, t =>
                    {
                        var a = t.Select(r => (double)r.Risk!.Amount!.Value).ToArray();
                        return new AmountStats(a.Length, (decimal)Percentile(a, 0.5), (decimal)Percentile(a, 0.95), (decimal)a.Max());
                    }, StringComparer.Ordinal)
                };
            })
            .OrderBy(b => b.Tenant, StringComparer.Ordinal).ThenBy(b => b.Agent, StringComparer.Ordinal)
    ];

    /// <summary>Linear interpolation between closest ranks, as PostgreSQL's <c>percentile_cont</c>.</summary>
    public static double Percentile(double[] values, double p)
    {
        if (values.Length == 0) return 0;
        var sorted = values.Order().ToArray();
        var rank = p * (sorted.Length - 1);
        var lo = (int)Math.Floor(rank);
        var hi = (int)Math.Ceiling(rank);
        return sorted[lo] + (sorted[hi] - sorted[lo]) * (rank - lo);
    }
}

/// <summary>
/// The baselines computed in PostgreSQL, so 14 days of audit never leave the database. Grouped by tenant and agent
/// (P3.9): rows are keyed <c>tenant|agent</c>.
/// </summary>
public sealed class PostgresAuditStatistics(NpgsqlDataSource db) : IAuditStatistics
{
    // Permitted decisions of a known agent in the window. Decisions have dec_ ids (admin, output and run records don't).
    private const string Permitted = """
        ts >= @from AND ts < @to AND decision_id LIKE 'dec\_%' AND decision IN ('Permit', 'PermitWithObligations') AND agent <> ''
        """;

    public async Task<IReadOnlyList<AgentBaseline>> BaselinesAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken ct = default)
    {
        var totals = new Dictionary<string, (long Calls, int Days, double Peak)>(StringComparer.Ordinal);
        var tools = new Dictionary<string, Dictionary<string, long>>(StringComparer.Ordinal);
        var hours = new Dictionary<string, long[]>(StringComparer.Ordinal);
        var amounts = new Dictionary<string, Dictionary<string, AmountStats>>(StringComparer.Ordinal);

        await using var batch = db.CreateBatch();
        batch.BatchCommands.Add(Command($"""
            SELECT tenant || '|' || agent, count(*), count(DISTINCT (ts AT TIME ZONE 'UTC')::date) FROM decision_audit WHERE {Permitted} GROUP BY tenant, agent
            """, from, to));
        batch.BatchCommands.Add(Command($"""
            SELECT tenant || '|' || agent, percentile_cont(0.95) WITHIN GROUP (ORDER BY n) FROM
              (SELECT tenant, agent, date_trunc('minute', ts) AS m, count(*) AS n FROM decision_audit WHERE {Permitted} GROUP BY tenant, agent, m) per_minute
            GROUP BY tenant, agent
            """, from, to));
        batch.BatchCommands.Add(Command($"SELECT tenant || '|' || agent, tool, count(*) FROM decision_audit WHERE {Permitted} GROUP BY tenant, agent, tool", from, to));
        batch.BatchCommands.Add(Command($"""
            SELECT tenant || '|' || agent, extract(hour FROM ts AT TIME ZONE 'UTC')::int, count(*) FROM decision_audit WHERE {Permitted} GROUP BY 1, 2
            """, from, to));
        batch.BatchCommands.Add(Command($"""
            SELECT tenant || '|' || agent, tool, count(*), percentile_cont(0.5) WITHIN GROUP (ORDER BY risk_amount),
                   percentile_cont(0.95) WITHIN GROUP (ORDER BY risk_amount), max(risk_amount)
            FROM decision_audit WHERE {Permitted} AND risk_amount IS NOT NULL GROUP BY tenant, agent, tool
            """, from, to));

        await using var r = await batch.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) totals[r.GetString(0)] = (r.GetInt64(1), (int)r.GetInt64(2), 0);
        await r.NextResultAsync(ct);
        while (await r.ReadAsync(ct))
            if (totals.TryGetValue(r.GetString(0), out var t)) totals[r.GetString(0)] = t with { Peak = r.GetDouble(1) };
        await r.NextResultAsync(ct);
        while (await r.ReadAsync(ct)) Of(tools, r.GetString(0))[r.GetString(1)] = r.GetInt64(2);
        await r.NextResultAsync(ct);
        while (await r.ReadAsync(ct))
        {
            if (!hours.TryGetValue(r.GetString(0), out var h)) hours[r.GetString(0)] = h = new long[24];
            h[r.GetInt32(1)] = r.GetInt64(2);
        }
        await r.NextResultAsync(ct);
        while (await r.ReadAsync(ct))
            Of(amounts, r.GetString(0))[r.GetString(1)] =
                new AmountStats(r.GetInt64(2), (decimal)r.GetDouble(3), (decimal)r.GetDouble(4), r.GetDecimal(5));

        return
        [
            .. totals.Select(kv => new AgentBaseline
            {
                Tenant = kv.Key[..kv.Key.IndexOf('|')], Agent = AuditBaselines.Bare(kv.Key[(kv.Key.IndexOf('|') + 1)..]), From = from, To = to,
                Calls = kv.Value.Calls, ActiveDays = kv.Value.Days, PeakPerMinute = kv.Value.Peak,
                Tools = tools.GetValueOrDefault(kv.Key) ?? [],
                Hours = hours.GetValueOrDefault(kv.Key) ?? new long[24],
                Amounts = amounts.GetValueOrDefault(kv.Key) ?? []
            }).OrderBy(b => b.Tenant, StringComparer.Ordinal).ThenBy(b => b.Agent, StringComparer.Ordinal)
        ];
    }

    private static Dictionary<string, T> Of<T>(Dictionary<string, Dictionary<string, T>> d, string key) =>
        d.TryGetValue(key, out var v) ? v : d[key] = new Dictionary<string, T>(StringComparer.Ordinal);

    private static NpgsqlBatchCommand Command(string sql, DateTimeOffset from, DateTimeOffset to)
    {
        var c = new NpgsqlBatchCommand(sql.Replace("@from", "$1").Replace("@to", "$2"));
        c.Parameters.Add(new NpgsqlParameter<DateTime> { TypedValue = from.UtcDateTime });
        c.Parameters.Add(new NpgsqlParameter<DateTime> { TypedValue = to.UtcDateTime });
        return c;
    }
}
