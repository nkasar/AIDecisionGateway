using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Npgsql;

namespace DecisionGateway.Infrastructure.Audit;

/// <summary>
/// Hash chains: each record's hash covers its own content and the previous record's hash in the same chain. One chain
/// per tenant (P3.9), so a tenant's audit can be verified and exported on its own; records sealed before P3.9 form one
/// shared chain (<see cref="AuditRecord.ChainOf"/>).
/// </summary>
public static class AuditHasher
{
    public const string Genesis = "sha256:genesis";
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public static string Serialize(AuditRecord r) => JsonSerializer.Serialize(r, Json);
    public static AuditRecord Deserialize(string json) => JsonSerializer.Deserialize<AuditRecord>(json, Json)!;

    /// <param name="tenantSequence">Position in the tenant's chain; null only for the shared chain from before P3.9.</param>
    public static AuditRecord Seal(AuditRecord record, long sequence, string prevHash, long? tenantSequence = null)
    {
        var unsealed = record with { Sequence = sequence, TenantSequence = tenantSequence, PrevHash = prevHash, Hash = "" };
        return unsealed with { Hash = Compute(unsealed) };
    }

    public static string Compute(AuditRecord record)
    {
        var payload = Serialize(record with { Hash = "" });
        return "sha256:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(record.PrevHash + "\n" + payload)));
    }

    /// <summary>
    /// Verifies records in sequence order, each against the one before it in its own chain. A chain starts at genesis,
    /// or at <paramref name="startOf"/> of its first record (a store that dropped older records).
    /// </summary>
    public static AuditVerification Verify(IEnumerable<AuditRecord> ordered, Func<AuditRecord, string>? startOf = null)
    {
        var check = new AuditChainCheck(startOf);
        foreach (var r in ordered)
            if (check.Add(r) is { } broken) return broken;
        return check.Intact();
    }

    /// <summary>The first record of its chain, which must start at genesis.</summary>
    public static bool StartsChain(AuditRecord r) => r.TenantSequence is { } t ? t == 1 : r.Sequence == 1;

    /// <summary>
    /// One record against its neighbours in its chain. With no previous record held (the first record, or an in-memory
    /// store that dropped older ones), the link back is taken on trust only for a chain's first record, which must start
    /// at genesis.
    /// </summary>
    public static AuditRecordCheck Check(AuditRecord record, AuditRecord? previous, AuditRecord? next, bool previousDropped = false) => new(
        record.Sequence,
        Compute(record) == record.Hash,
        previous is not null ? previous.Hash == record.PrevHash
            : StartsChain(record) ? record.PrevHash == Genesis : previousDropped,
        next is null ? null : next.PrevHash == record.Hash);

    /// <summary>A page from records already filtered and ordered newest first (one more than the limit, if there are more).</summary>
    public static AuditPage Page(List<AuditRecord> newestFirst, int limit) =>
        newestFirst.Count > limit ? new AuditPage(newestFirst.Take(limit).ToList(), newestFirst[limit - 1].Sequence) : new AuditPage(newestFirst, null);
}

/// <summary>
/// Checks audit records one after another (see <see cref="AuditHasher.Verify"/>), keeping only the last hash of each
/// chain: a store hands it a page at a time.
/// </summary>
internal sealed class AuditChainCheck(Func<AuditRecord, string>? startOf = null)
{
    private readonly Dictionary<string, string> _last = new(StringComparer.Ordinal);
    private long _checked;

    /// <summary>Checks the next record; an answer means the chain is broken there.</summary>
    public AuditVerification? Add(AuditRecord r)
    {
        _checked++;
        var chain = AuditRecord.ChainOf(r);
        var prev = _last.TryGetValue(chain, out var p) ? p : startOf?.Invoke(r) ?? AuditHasher.Genesis;
        if (r.PrevHash != prev || AuditHasher.Compute(r) != r.Hash) return Broken(r.Sequence);
        _last[chain] = r.Hash;
        return null;
    }

    /// <summary>The next record as stored; one that can't be read was changed, so the chain is broken there.</summary>
    public AuditVerification? Add(long sequence, string payload)
    {
        AuditRecord? r;
        try { r = AuditHasher.Deserialize(payload); }
        catch (JsonException) { r = null; }
        if (r is not null) return Add(r);
        _checked++;
        return Broken(sequence);
    }

    public AuditVerification Intact() =>
        new(true, _checked, null, _checked == 0 ? "No records yet." : _last.Count > 1 ? $"{_last.Count} chains intact." : "Chain intact.");

    private AuditVerification Broken(long sequence) => new(false, _checked, sequence, $"Chain broken at sequence {sequence}.");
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
    private readonly Dictionary<string, (long Count, string Hash)> _chains = new(StringComparer.Ordinal);
    private bool _truncated;

    public ValueTask<AuditRecord> AppendAsync(AuditRecord record, CancellationToken ct = default)
    {
        lock (_gate)
        {
            var (count, last) = _chains.GetValueOrDefault(record.Tenant, (0, AuditHasher.Genesis));
            var sealedRecord = AuditHasher.Seal(record, ++_sequence, last, count + 1);
            _chains[record.Tenant] = (count + 1, sealedRecord.Hash);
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

    public ValueTask<AuditVerification> VerifyAsync(CancellationToken ct = default) => Verify(null);

    public ValueTask<AuditVerification> VerifyAsync(string tenant, CancellationToken ct = default) => Verify(tenant);

    private ValueTask<AuditVerification> Verify(string? tenant)
    {
        List<AuditRecord> copy;
        bool truncated;
        lock (_gate) { copy = _records.Where(r => tenant is null || AuditRecord.ChainOf(r) == tenant).ToList(); truncated = _truncated; }
        // If the oldest records were evicted, each chain is verified from its first record still held.
        return ValueTask.FromResult(AuditHasher.Verify(copy, truncated ? r => r.PrevHash : null));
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
            var chain = AuditRecord.ChainOf(r);
            var previous = node.Previous;
            while (previous is not null && AuditRecord.ChainOf(previous.Value) != chain) previous = previous.Previous;
            var next = node.Next;
            while (next is not null && AuditRecord.ChainOf(next.Value) != chain) next = next.Next;
            return ValueTask.FromResult<AuditRecordCheck?>(AuditHasher.Check(r, previous?.Value, next?.Value,
                previousDropped: previous is null && _truncated));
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
public sealed class PostgresAuditSink(NpgsqlDataSource db, ILogger<PostgresAuditSink> logger, int maxBatch = 256, int verifyPage = 1000) : IAuditSink, IAuditFeed, IHostedService, IAsyncDisposable
{
    private const long ChainLockKey = 0x4447_4155_4449_54; // "DGAUDIT"
    private const long SchemaLockKey = 0x4447_4155_4453_43; // "DGAUDSC"

    private sealed record Pending(AuditRecord Record, TaskCompletionSource<AuditRecord> Done);

    private readonly System.Threading.Channels.Channel<Pending> _queue =
        System.Threading.Channels.Channel.CreateUnbounded<Pending>(new() { SingleReader = true });
    private readonly CancellationTokenSource _stopping = new();
    private Task? _writer;
    private readonly Lock _startGate = new();

    /// <summary>Longest one batch may take. A frozen database (connected, no answers) fails it, as one that is down does.</summary>
    private static readonly TimeSpan WriteLimit = TimeSpan.FromSeconds(10);
    /// <summary>Once a batch takes this long, new records fail at once instead of queueing behind it.</summary>
    private static readonly TimeSpan StuckAfter = TimeSpan.FromSeconds(5);
    private long _writingSince;   // a timestamp; 0 between batches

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
                    -- P3.9: one hash chain per tenant; tenant_seq is the record's place in it (null: the shared chain from before).
                    ALTER TABLE decision_audit ADD COLUMN IF NOT EXISTS tenant_seq bigint;
                    CREATE UNIQUE INDEX IF NOT EXISTS ux_decision_audit_tenant_seq ON decision_audit (tenant, tenant_seq) WHERE tenant_seq IS NOT NULL;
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
        if (Interlocked.Read(ref _writingSince) is var since and not 0 && System.Diagnostics.Stopwatch.GetElapsedTime(since) > StuckAfter)
            throw new TimeoutException("The audit store doesn't answer.");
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
                var written = await WriteInTimeAsync(batch, stopping);
                Interlocked.Increment(ref _batches);
                for (var i = 0; i < batch.Count; i++) batch[i].Done.TrySetResult(written[i]);
            }
            catch (PostgresException ex) when (IsAboutOneRecord(ex))
            {
                await WriteOneByOneAsync(batch, stopping);
            }
            catch (Exception ex)
            {
                // Nothing in the batch was committed: every caller fails (its decision fails closed).
                logger.LogError(ex, "Audit batch of {Count} records failed", batch.Count);
                foreach (var p in batch) p.Done.TrySetException(ex);
            }
        }
    }

    /// <summary>Content PostgreSQL can't store (class 22, such as a null character), or a decision already stored: the store works.</summary>
    private static bool IsAboutOneRecord(PostgresException ex) =>
        ex.SqlState.StartsWith("22", StringComparison.Ordinal) || ex.SqlState == PostgresErrorCodes.UniqueViolation;

    /// <summary>After a batch failed over one record: that one fails alone, not the decisions that share its batch.</summary>
    private async Task WriteOneByOneAsync(List<Pending> batch, CancellationToken stopping)
    {
        Exception? down = null;
        foreach (var p in batch)
        {
            if (down is not null) { p.Done.TrySetException(down); continue; }
            try
            {
                var written = await WriteInTimeAsync([p], stopping);
                Interlocked.Increment(ref _batches);
                p.Done.TrySetResult(written[0]);
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Audit record {DecisionId} failed", p.Record.DecisionId);
                if (ex is not PostgresException one || !IsAboutOneRecord(one)) down = ex;   // the store itself: the rest would fail too
                p.Done.TrySetException(ex is PostgresException pg && pg.SqlState.StartsWith("22", StringComparison.Ordinal)
                    ? new AuditRecordRejectedException($"The audit store can't store record {p.Record.DecisionId}.", ex) : ex);
            }
        }
    }

    private async Task<AuditRecord[]> WriteInTimeAsync(List<Pending> batch, CancellationToken stopping)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(stopping);
        limit.CancelAfter(WriteLimit);
        Interlocked.Exchange(ref _writingSince, System.Diagnostics.Stopwatch.GetTimestamp());
        // Its own list, and not waited for much longer than the limit: cancelling asks the frozen database too.
        try { return await WriteBatchAsync([.. batch], limit.Token).WaitAsync(WriteLimit + TimeSpan.FromSeconds(2), CancellationToken.None); }
        catch (OperationCanceledException ex) when (!stopping.IsCancellationRequested) { throw new TimeoutException("The audit store doesn't answer.", ex); }
        finally { Interlocked.Exchange(ref _writingSince, 0); }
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
        await using (var last = new NpgsqlCommand("SELECT seq FROM decision_audit ORDER BY seq DESC LIMIT 1", conn, tx))
            if (await last.ExecuteScalarAsync(ct) is long s) seq = s;

        // The end of each tenant's chain (P3.9).
        var chains = new Dictionary<string, (long Count, string Hash)>(StringComparer.Ordinal);
        foreach (var tenant in batch.Select(b => b.Record.Tenant).Distinct(StringComparer.Ordinal))
        {
            await using var end = new NpgsqlCommand(
                "SELECT tenant_seq, hash FROM decision_audit WHERE tenant = @t AND tenant_seq IS NOT NULL ORDER BY tenant_seq DESC LIMIT 1", conn, tx);
            end.Parameters.AddWithValue("t", tenant);
            await using var reader = await end.ExecuteReaderAsync(ct);
            chains[tenant] = await reader.ReadAsync(ct) ? (reader.GetInt64(0), reader.GetString(1)) : (0, AuditHasher.Genesis);
        }

        var written = new AuditRecord[batch.Count];
        await using var insert = new NpgsqlBatch(conn, tx);
        for (var i = 0; i < batch.Count; i++)
        {
            var tenant = batch[i].Record.Tenant;
            var (count, prev) = chains[tenant];
            var sealedRecord = AuditHasher.Seal(batch[i].Record, ++seq, prev, count + 1);
            chains[tenant] = (count + 1, sealedRecord.Hash);
            written[i] = sealedRecord;
            var cmd = new NpgsqlBatchCommand("""
                INSERT INTO decision_audit (seq, decision_id, ts, tenant, subject, tool, decision, prev_hash, hash, payload, agent, approval_id, risk_score, risk_amount, tenant_seq)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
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
            cmd.Parameters.Add(new NpgsqlParameter<long?> { TypedValue = sealedRecord.TenantSequence });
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

    public ValueTask<AuditVerification> VerifyAsync(CancellationToken ct = default) => VerifyAsync(null, ct);

    public async ValueTask<AuditVerification> VerifyAsync(string? tenant, CancellationToken ct = default)
    {
        // The audit only grows, so it is read a page at a time: never all of it in memory, and no query that runs for minutes.
        // Up to the last record there is now; under load the check would otherwise run after new ones for as long as they come.
        await using var end = db.CreateCommand("SELECT COALESCE(max(seq), 0) FROM decision_audit");
        var last = (long)(await end.ExecuteScalarAsync(ct))!;
        var check = new AuditChainCheck();
        var page = new List<(long Position, long Seq, string Payload)>(verifyPage);
        for (var after = long.MinValue; ; after = page[^1].Position)
        {
            page.Clear();
            // A tenant's chain by its own numbers (ux_decision_audit_tenant_seq), so other tenants' records aren't read.
            await using (var cmd = db.CreateCommand(tenant is null
                ? "SELECT seq, seq, payload FROM decision_audit WHERE seq > @after AND seq <= @last ORDER BY seq LIMIT @n"
                : "SELECT tenant_seq, seq, payload FROM decision_audit WHERE tenant = @t AND tenant_seq > @after AND seq <= @last ORDER BY tenant_seq LIMIT @n"))
            {
                cmd.Parameters.AddWithValue("after", after);
                cmd.Parameters.AddWithValue("last", last);
                cmd.Parameters.AddWithValue("n", verifyPage);
                if (tenant is not null) cmd.Parameters.AddWithValue("t", tenant);
                await using var reader = await cmd.ExecuteReaderAsync(ct);
                while (await reader.ReadAsync(ct)) page.Add((reader.GetInt64(0), reader.GetInt64(1), reader.GetString(2)));
            }
            // Checked after the connection went back to the pool.
            foreach (var (_, seq, payload) in page)
                if (check.Add(seq, payload) is { } broken) return broken;
            if (page.Count < verifyPage) return check.Intact();
        }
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
        Filter("tenant = ANY(@tenants)", "tenants", q.Tenants?.ToArray());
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
              -- Neighbours in the record's chain (P3.9): its tenant's, or the shared one of records from before.
              LEFT JOIN decision_audit p ON CASE WHEN a.tenant_seq IS NULL THEN p.seq = a.seq - 1 AND p.tenant_seq IS NULL
                                                 ELSE p.tenant = a.tenant AND p.tenant_seq = a.tenant_seq - 1 END
              LEFT JOIN decision_audit n ON CASE WHEN a.tenant_seq IS NULL THEN n.seq = a.seq + 1 AND n.tenant_seq IS NULL
                                                 ELSE n.tenant = a.tenant AND n.tenant_seq = a.tenant_seq + 1 END
             WHERE a.decision_id = @id
            """);
        cmd.Parameters.AddWithValue("id", decisionId);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct)) return null;
        AuditRecord? At(int i) => reader.IsDBNull(i) ? null : AuditHasher.Deserialize(reader.GetString(i));
        return AuditHasher.Check(At(0)!, At(1), At(2));
    }
}
