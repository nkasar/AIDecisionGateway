using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Npgsql;

namespace DecisionGateway.Infrastructure.Audit;

/// <summary>Hash chain: each record's hash covers its own content and the previous record's hash.</summary>
public static class AuditHasher
{
    public const string Genesis = "sha256:genesis";
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public static string Serialize(AuditRecord r) => JsonSerializer.Serialize(r, Json);
    public static AuditRecord Deserialize(string json) => JsonSerializer.Deserialize<AuditRecord>(json, Json)!;

    public static AuditRecord Seal(AuditRecord record, long sequence, string prevHash)
    {
        var unsealed = record with { Sequence = sequence, PrevHash = prevHash, Hash = "" };
        return unsealed with { Hash = Compute(unsealed) };
    }

    public static string Compute(AuditRecord record)
    {
        var payload = Serialize(record with { Hash = "" });
        return "sha256:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(record.PrevHash + "\n" + payload)));
    }

    public static AuditVerification Verify(IEnumerable<AuditRecord> ordered, string startPrevHash = Genesis)
    {
        var prev = startPrevHash;
        long n = 0;
        foreach (var r in ordered)
        {
            n++;
            if (r.PrevHash != prev || Compute(r) != r.Hash)
                return new AuditVerification(false, n, r.Sequence, $"Chain broken at sequence {r.Sequence}.");
            prev = r.Hash;
        }
        return new AuditVerification(true, n, null, n == 0 ? "No records yet." : "Chain intact.");
    }

    /// <summary>
    /// One record against its neighbours. With no previous record held (the first record, or an in-memory store that
    /// dropped older ones), the link back is taken on trust only for sequence 1, which must start at genesis.
    /// </summary>
    public static AuditRecordCheck Check(AuditRecord record, AuditRecord? previous, AuditRecord? next, bool previousDropped = false) => new(
        record.Sequence,
        Compute(record) == record.Hash,
        previous is not null ? previous.Hash == record.PrevHash
            : record.Sequence == 1 ? record.PrevHash == Genesis : previousDropped,
        next is null ? null : next.PrevHash == record.Hash);

    /// <summary>A page from records already filtered and ordered newest first (one more than the limit, if there are more).</summary>
    public static AuditPage Page(List<AuditRecord> newestFirst, int limit) =>
        newestFirst.Count > limit ? new AuditPage(newestFirst.Take(limit).ToList(), newestFirst[limit - 1].Sequence) : new AuditPage(newestFirst, null);
}

/// <summary>Development / test audit store. Bounded, lost on restart.</summary>
public sealed class InMemoryAuditSink(int capacity = 10_000) : IAuditSink, IAuditStatistics, IAuditFeed
{
    public Task<IReadOnlyList<AuditRecord>> AfterAsync(long after, int limit, CancellationToken ct = default)
    {
        lock (_gate) return Task.FromResult<IReadOnlyList<AuditRecord>>(_records.Where(r => r.Sequence > after).Take(limit).ToList());
    }

    private readonly Lock _gate = new();
    private readonly LinkedList<AuditRecord> _records = new();
    private readonly Dictionary<string, AuditRecord> _byId = new();
    private long _sequence;
    private string _lastHash = AuditHasher.Genesis;
    private bool _truncated;

    public ValueTask<AuditRecord> AppendAsync(AuditRecord record, CancellationToken ct = default)
    {
        lock (_gate)
        {
            var sealedRecord = AuditHasher.Seal(record, ++_sequence, _lastHash);
            _lastHash = sealedRecord.Hash;
            _records.AddLast(sealedRecord);
            _byId[sealedRecord.DecisionId] = sealedRecord;
            if (_records.Count > capacity)
            {
                _byId.Remove(_records.First!.Value.DecisionId);
                _records.RemoveFirst();
                _truncated = true;
            }
            return ValueTask.FromResult(sealedRecord);
        }
    }

    public ValueTask<AuditRecord?> GetAsync(string decisionId, CancellationToken ct = default)
    {
        lock (_gate) return ValueTask.FromResult(_byId.GetValueOrDefault(decisionId));
    }

    public Task<IReadOnlyList<AgentBaseline>> BaselinesAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken ct = default)
    {
        AuditRecord[] records;
        lock (_gate) records = [.. _records];
        return Task.FromResult(AuditBaselines.From(records, from, to));
    }

    public ValueTask<IReadOnlyList<AuditRecord>> RecentAsync(int limit, CancellationToken ct = default)
    {
        lock (_gate) return ValueTask.FromResult<IReadOnlyList<AuditRecord>>(_records.Reverse().Take(limit).ToList());
    }

    public ValueTask<AuditVerification> VerifyAsync(CancellationToken ct = default)
    {
        List<AuditRecord> copy;
        bool truncated;
        lock (_gate) { copy = _records.ToList(); truncated = _truncated; }
        // If the oldest records were evicted, verify from the first record still held.
        var start = truncated && copy.Count > 0 ? copy[0].PrevHash : AuditHasher.Genesis;
        return ValueTask.FromResult(AuditHasher.Verify(copy, start));
    }

    public ValueTask<AuditPage> SearchAsync(AuditQuery query, CancellationToken ct = default)
    {
        var q = query.Normalized();
        lock (_gate) return ValueTask.FromResult(AuditHasher.Page(_records.Reverse().Where(q.Matches).Take(q.Limit + 1).ToList(), q.Limit));
    }

    public ValueTask<AuditRecordCheck?> CheckAsync(string decisionId, CancellationToken ct = default)
    {
        lock (_gate)
        {
            if (!_byId.TryGetValue(decisionId, out var r)) return ValueTask.FromResult<AuditRecordCheck?>(null);
            var node = _records.Find(r)!;
            return ValueTask.FromResult<AuditRecordCheck?>(AuditHasher.Check(r, node.Previous?.Value, node.Next?.Value,
                previousDropped: node.Previous is null && _truncated));
        }
    }
}

/// <summary>
/// Durable audit store in PostgreSQL. Appends are queued in order and written in batches by one writer per process
/// (P3.7): one transaction and one transaction-scoped advisory lock per batch, so the hash chain stays linear across
/// several decision-service replicas without one round trip to the lock per record. <see cref="AppendAsync"/> still
/// returns only once its record is committed ("no audit, no permit" is unchanged); under load, concurrent decisions
/// share a commit. The record is stored as exact JSON text so it can be re-hashed byte for byte.
/// </summary>
public sealed class PostgresAuditSink(NpgsqlDataSource db, ILogger<PostgresAuditSink> logger, int maxBatch = 256) : IAuditSink, IAuditFeed, IHostedService, IAsyncDisposable
{
    private const long ChainLockKey = 0x4447_4155_4449_54; // "DGAUDIT"
    private const long SchemaLockKey = 0x4447_4155_4453_43; // "DGAUDSC"

    private sealed record Pending(AuditRecord Record, TaskCompletionSource<AuditRecord> Done);

    private readonly System.Threading.Channels.Channel<Pending> _queue =
        System.Threading.Channels.Channel.CreateUnbounded<Pending>(new() { SingleReader = true });
    private readonly CancellationTokenSource _stopping = new();
    private Task? _writer;
    private readonly Lock _startGate = new();

    /// <summary>Batches committed and records written, for tests and the batch-size metric.</summary>
    public long Batches => Interlocked.Read(ref _batches);
    private long _batches;
    private int _disposed;

    public async Task StartAsync(CancellationToken ct)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                // Replicas that start together would deadlock on the DDL below: one at a time.
                await using var conn = await db.OpenConnectionAsync(ct);
                await using var tx = await conn.BeginTransactionAsync(ct);
                await using (var lockCmd = new NpgsqlCommand("SELECT pg_advisory_xact_lock(@k)", conn, tx))
                {
                    lockCmd.Parameters.AddWithValue("k", SchemaLockKey);
                    await lockCmd.ExecuteNonQueryAsync(ct);
                }
                await using var cmd = new NpgsqlCommand("""
                    CREATE TABLE IF NOT EXISTS decision_audit (
                        seq          bigint PRIMARY KEY,
                        decision_id  text NOT NULL UNIQUE,
                        ts           timestamptz NOT NULL,
                        tenant       text NOT NULL,
                        subject      text NOT NULL,
                        tool         text NOT NULL,
                        decision     text NOT NULL,
                        prev_hash    text NOT NULL,
                        hash         text NOT NULL,
                        payload      text NOT NULL);
                    CREATE INDEX IF NOT EXISTS ix_decision_audit_ts ON decision_audit (ts);
                    -- P2.5 audit search: the agent and the linked approval, copied out of the record (backfilled once).
                    ALTER TABLE decision_audit ADD COLUMN IF NOT EXISTS agent text;
                    ALTER TABLE decision_audit ADD COLUMN IF NOT EXISTS approval_id text;
                    UPDATE decision_audit SET
                        agent = COALESCE(payload::jsonb -> 'actors' ->> 0, CASE WHEN subject LIKE 'agent:%' THEN subject END, ''),
                        approval_id = payload::jsonb ->> 'approvalId'
                      WHERE agent IS NULL;
                    CREATE INDEX IF NOT EXISTS ix_decision_audit_agent ON decision_audit (agent, seq);
                    CREATE INDEX IF NOT EXISTS ix_decision_audit_subject ON decision_audit (subject, seq);
                    CREATE INDEX IF NOT EXISTS ix_decision_audit_tool ON decision_audit (tool, seq);
                    CREATE INDEX IF NOT EXISTS ix_decision_audit_decision ON decision_audit (decision, seq);
                    CREATE INDEX IF NOT EXISTS ix_decision_audit_approval ON decision_audit (approval_id) WHERE approval_id IS NOT NULL;
                    -- P3.6 risk: the score and the amount it read, copied out of the record for the baselines (new records only).
                    ALTER TABLE decision_audit ADD COLUMN IF NOT EXISTS risk_score smallint;
                    ALTER TABLE decision_audit ADD COLUMN IF NOT EXISTS risk_amount numeric;
                    """, conn, tx);
                await cmd.ExecuteNonQueryAsync(ct);
                await tx.CommitAsync(ct);
                logger.LogInformation("PostgreSQL audit store ready");
                break;
            }
            catch (NpgsqlException ex) when (attempt < 15)
            {
                logger.LogWarning("PostgreSQL not ready ({Error}); retry {Attempt}", ex.Message, attempt);
                await Task.Delay(TimeSpan.FromSeconds(2), ct);
            }
        }
        EnsureWriter();
    }

    private void EnsureWriter()
    {
        if (_writer is not null) return;
        lock (_startGate) _writer ??= Task.Run(() => WriteLoopAsync(_stopping.Token), CancellationToken.None);
    }

    public async Task StopAsync(CancellationToken ct)
    {
        _queue.Writer.TryComplete();
        if (_writer is not null) await Task.WhenAny(_writer, Task.Delay(Timeout.Infinite, ct));
    }

    public async ValueTask DisposeAsync()
    {
        // The container can dispose it twice (as the audit sink and as a hosted service).
        if (Interlocked.Exchange(ref _disposed, 1) == 1) return;
        _queue.Writer.TryComplete();
        if (_writer is not null) await Task.WhenAny(_writer, Task.Delay(TimeSpan.FromSeconds(5)));
        _stopping.Cancel();
        _stopping.Dispose();
    }

    public async ValueTask<AuditRecord> AppendAsync(AuditRecord record, CancellationToken ct = default)
    {
        EnsureWriter();
        var pending = new Pending(record, new TaskCompletionSource<AuditRecord>(TaskCreationOptions.RunContinuationsAsynchronously));
        if (!_queue.Writer.TryWrite(pending)) throw new InvalidOperationException("The audit store is shutting down.");
        // The caller may stop waiting; the record is still written in order.
        return await pending.Done.Task.WaitAsync(ct);
    }

    private async Task WriteLoopAsync(CancellationToken stopping)
    {
        var batch = new List<Pending>(maxBatch);
        while (await _queue.Reader.WaitToReadAsync(CancellationToken.None))
        {
            batch.Clear();
            while (batch.Count < maxBatch && _queue.Reader.TryRead(out var p)) batch.Add(p);
            if (batch.Count == 0) continue;
            try
            {
                var written = await WriteBatchAsync(batch, stopping);
                Interlocked.Increment(ref _batches);
                for (var i = 0; i < batch.Count; i++) batch[i].Done.TrySetResult(written[i]);
            }
            catch (Exception ex)
            {
                // Nothing in the batch was committed: every caller fails (its decision fails closed).
                logger.LogError(ex, "Audit batch of {Count} records failed", batch.Count);
                foreach (var p in batch) p.Done.TrySetException(ex);
            }
        }
    }

    private async Task<AuditRecord[]> WriteBatchAsync(List<Pending> batch, CancellationToken ct)
    {
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);

        await using (var lockCmd = new NpgsqlCommand("SELECT pg_advisory_xact_lock(@k)", conn, tx))
        {
            lockCmd.Parameters.AddWithValue("k", ChainLockKey);
            await lockCmd.ExecuteNonQueryAsync(ct);
        }

        long seq = 0;
        var prev = AuditHasher.Genesis;
        await using (var last = new NpgsqlCommand("SELECT seq, hash FROM decision_audit ORDER BY seq DESC LIMIT 1", conn, tx))
        await using (var reader = await last.ExecuteReaderAsync(ct))
        {
            if (await reader.ReadAsync(ct)) { seq = reader.GetInt64(0); prev = reader.GetString(1); }
        }

        var written = new AuditRecord[batch.Count];
        await using var insert = new NpgsqlBatch(conn, tx);
        for (var i = 0; i < batch.Count; i++)
        {
            var sealedRecord = AuditHasher.Seal(batch[i].Record, ++seq, prev);
            prev = sealedRecord.Hash;
            written[i] = sealedRecord;
            var cmd = new NpgsqlBatchCommand("""
                INSERT INTO decision_audit (seq, decision_id, ts, tenant, subject, tool, decision, prev_hash, hash, payload, agent, approval_id, risk_score, risk_amount)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
                """);
            cmd.Parameters.Add(new NpgsqlParameter { Value = sealedRecord.Sequence });
            cmd.Parameters.Add(new NpgsqlParameter { Value = sealedRecord.DecisionId });
            cmd.Parameters.Add(new NpgsqlParameter { Value = sealedRecord.Timestamp.UtcDateTime });
            cmd.Parameters.Add(new NpgsqlParameter { Value = sealedRecord.Tenant });
            cmd.Parameters.Add(new NpgsqlParameter { Value = sealedRecord.Subject });
            cmd.Parameters.Add(new NpgsqlParameter { Value = sealedRecord.Tool });
            cmd.Parameters.Add(new NpgsqlParameter { Value = sealedRecord.Decision.ToString() });
            cmd.Parameters.Add(new NpgsqlParameter { Value = sealedRecord.PrevHash });
            cmd.Parameters.Add(new NpgsqlParameter { Value = sealedRecord.Hash });
            cmd.Parameters.Add(new NpgsqlParameter { Value = AuditHasher.Serialize(sealedRecord) });
            cmd.Parameters.Add(new NpgsqlParameter { Value = AuditKinds.AgentOf(sealedRecord) ?? "" });
            cmd.Parameters.Add(new NpgsqlParameter { Value = (object?)sealedRecord.ApprovalId ?? DBNull.Value });
            cmd.Parameters.Add(new NpgsqlParameter<short?> { TypedValue = (short?)sealedRecord.Risk?.Score });
            cmd.Parameters.Add(new NpgsqlParameter<decimal?> { TypedValue = sealedRecord.Risk?.Amount });
            insert.BatchCommands.Add(cmd);
        }
        await insert.ExecuteNonQueryAsync(ct);
        await tx.CommitAsync(ct);
        return written;
    }

    public async ValueTask<AuditRecord?> GetAsync(string decisionId, CancellationToken ct = default)
    {
        await using var cmd = db.CreateCommand("SELECT payload FROM decision_audit WHERE decision_id = @id");
        cmd.Parameters.AddWithValue("id", decisionId);
        return await cmd.ExecuteScalarAsync(ct) is string json ? AuditHasher.Deserialize(json) : null;
    }

    public async Task<IReadOnlyList<AuditRecord>> AfterAsync(long after, int limit, CancellationToken ct = default)
    {
        // Batches commit under one advisory lock in sequence order, so a reader never sees a later record before an earlier one.
        await using var cmd = db.CreateCommand("SELECT payload FROM decision_audit WHERE seq > @after ORDER BY seq LIMIT @n");
        cmd.Parameters.AddWithValue("after", after);
        cmd.Parameters.AddWithValue("n", limit);
        var list = new List<AuditRecord>();
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) list.Add(AuditHasher.Deserialize(reader.GetString(0)));
        return list;
    }

    public async ValueTask<IReadOnlyList<AuditRecord>> RecentAsync(int limit, CancellationToken ct = default)
    {
        await using var cmd = db.CreateCommand("SELECT payload FROM decision_audit ORDER BY seq DESC LIMIT @n");
        cmd.Parameters.AddWithValue("n", limit);
        var list = new List<AuditRecord>();
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) list.Add(AuditHasher.Deserialize(reader.GetString(0)));
        return list;
    }

    public async ValueTask<AuditVerification> VerifyAsync(CancellationToken ct = default)
    {
        await using var cmd = db.CreateCommand("SELECT payload FROM decision_audit ORDER BY seq");
        var list = new List<AuditRecord>();
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) list.Add(AuditHasher.Deserialize(reader.GetString(0)));
        return AuditHasher.Verify(list);
    }

    public async ValueTask<AuditPage> SearchAsync(AuditQuery query, CancellationToken ct = default)
    {
        var q = query.Normalized();
        var where = new List<string>();
        await using var cmd = db.CreateCommand();
        void Filter(string sql, string name, object? value)
        {
            if (value is null) return;
            where.Add(sql);
            cmd.Parameters.AddWithValue(name, value);
        }
        Filter("agent = @agent", "agent", q.Agent);
        Filter("subject = @subject", "subject", q.Subject);
        Filter("tool = @tool", "tool", q.Tool);
        Filter("decision = @decision", "decision", q.Outcome?.ToString());
        Filter("approval_id = @approval", "approval", q.ApprovalId);
        Filter("ts >= @from", "from", q.From?.UtcDateTime);
        Filter("ts < @to", "to", q.To?.UtcDateTime);
        Filter("seq < @before", "before", q.Before);
        cmd.Parameters.AddWithValue("n", q.Limit + 1);
        cmd.CommandText = "SELECT payload FROM decision_audit" + (where.Count > 0 ? " WHERE " + string.Join(" AND ", where) : "") +
                          " ORDER BY seq DESC LIMIT @n";
        var list = new List<AuditRecord>();
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) list.Add(AuditHasher.Deserialize(reader.GetString(0)));
        return AuditHasher.Page(list, q.Limit);
    }

    public async ValueTask<AuditRecordCheck?> CheckAsync(string decisionId, CancellationToken ct = default)
    {
        await using var cmd = db.CreateCommand("""
            SELECT a.payload, p.payload, n.payload
              FROM decision_audit a
              LEFT JOIN decision_audit p ON p.seq = a.seq - 1
              LEFT JOIN decision_audit n ON n.seq = a.seq + 1
             WHERE a.decision_id = @id
            """);
        cmd.Parameters.AddWithValue("id", decisionId);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct)) return null;
        AuditRecord? At(int i) => reader.IsDBNull(i) ? null : AuditHasher.Deserialize(reader.GetString(i));
        return AuditHasher.Check(At(0)!, At(1), At(2));
    }
}
