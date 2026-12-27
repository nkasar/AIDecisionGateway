using DecisionGateway.Abstractions;
using DecisionGateway.Infrastructure.Audit;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Testcontainers.PostgreSql;

namespace DecisionGateway.IntegrationTests;

/// <summary>Audit search, paging, record checks and the one-time backfill (P2.5) on a real PostgreSQL.</summary>
[Trait("Category", "Integration")]
public sealed class PostgresAuditSinkTests : IAsyncLifetime
{
    private PostgreSqlContainer _pg = null!;
    private NpgsqlDataSource _db = null!;
    private PostgresAuditSink _sink = null!;
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly DateTimeOffset T0 = new(2026, 12, 10, 9, 0, 0, TimeSpan.Zero);

    public async ValueTask InitializeAsync()
    {
        _pg = new PostgreSqlBuilder("postgres:17-alpine").WithDatabase("auditdb").WithUsername("gateway").WithPassword("dev-only-password").Build();
        await _pg.StartAsync();
        _db = NpgsqlDataSource.Create(_pg.GetConnectionString());
        _sink = new PostgresAuditSink(_db, NullLogger<PostgresAuditSink>.Instance);
        await _sink.StartAsync(Ct);
    }

    public async ValueTask DisposeAsync()
    {
        await _sink.DisposeAsync();
        await _db.DisposeAsync();
        await _pg.DisposeAsync();
    }

    private static AuditRecord Record(int minute, string subject, string[] actors, string tool, DecisionOutcome outcome, string? approvalId = null) => new()
    {
        DecisionId = $"dec_{minute}", Timestamp = T0.AddMinutes(minute), Tenant = "contoso", Subject = subject, Actors = actors,
        Tool = tool, ArgumentsHash = "sha256:x", Decision = outcome, ApprovalId = approvalId
    };

    private async Task FillAsync()
    {
        await _sink.AppendAsync(Record(1, "user:alice", ["agent:invoice-assistant"], "invoices.get", DecisionOutcome.Permit), Ct);
        await _sink.AppendAsync(Record(2, "user:alice", ["agent:invoice-assistant"], "payments.pay", DecisionOutcome.RequireApproval, "apr_9"), Ct);
        await _sink.AppendAsync(Record(3, "user:bob", ["agent:support-copilot"], "kb.search", DecisionOutcome.Permit), Ct);
        await _sink.AppendAsync(Record(4, "agent:report-bot", [], "invoices.get", DecisionOutcome.Deny), Ct);
        await _sink.AppendAsync(Record(5, "user:alice", ["agent:invoice-assistant"], "payments.pay", DecisionOutcome.PermitWithObligations, "apr_9"), Ct);
    }

    [Fact]
    public async Task Two_replicas_appending_at_once_keep_one_linear_chain_in_batches()
    {
        // P3.7: each process writes its queue in batches (one lock per batch); the chain stays linear across both.
        await using var other = new PostgresAuditSink(_db, NullLogger<PostgresAuditSink>.Instance);
        await other.StartAsync(Ct);
        var writes = Enumerable.Range(0, 400).Select(i =>
            ((i % 2 == 0) ? _sink : other).AppendAsync(Record(i, "user:alice", ["agent:invoice-assistant"], "invoices.get", DecisionOutcome.Permit) with { DecisionId = $"dec_c{i}" }, Ct).AsTask());
        var written = await Task.WhenAll(writes);

        Assert.Equal(Enumerable.Range(1, 400).Select(i => (long)i), written.Select(r => r.Sequence).Order());
        var verified = await _sink.VerifyAsync(Ct);
        Assert.True(verified.Valid, verified.Message);
        Assert.Equal(400, verified.RecordsChecked);
        Assert.True(_sink.Batches + other.Batches < 400, $"{_sink.Batches} + {other.Batches} batches for 400 records");
        // Each caller got back its own sealed record.
        Assert.All(written, r => Assert.Equal(r.Hash, AuditHasher.Compute(r)));
    }

    [Fact]
    public async Task A_record_that_cannot_be_stored_fails_alone_and_a_repeated_one_is_not_stored_twice()
    {
        AuditRecord Good(int i) => Record(i, "user:alice", ["agent:invoice-assistant"], "invoices.get", DecisionOutcome.Permit) with { DecisionId = $"dec_g{i}" };
        await _sink.AppendAsync(Good(0), Ct);

        // Queued together, so they share batches: PostgreSQL text can't hold a null character.
        var good = Enumerable.Range(1, 100).Select(i => _sink.AppendAsync(Good(i), Ct).AsTask()).ToList();
        var bad = _sink.AppendAsync(Good(101) with { Tool = "a\0b" }, Ct).AsTask();
        var again = _sink.AppendAsync(Good(0), Ct).AsTask();
        good.AddRange(Enumerable.Range(102, 100).Select(i => _sink.AppendAsync(Good(i), Ct).AsTask()));

        await Task.WhenAll(good);
        await Assert.ThrowsAsync<AuditRecordRejectedException>(() => bad);
        Assert.Equal(PostgresErrorCodes.UniqueViolation, (await Assert.ThrowsAsync<PostgresException>(() => again)).SqlState);
        var verified = await _sink.VerifyAsync(Ct);
        Assert.True(verified.Valid, verified.Message);
        Assert.Equal(201, verified.RecordsChecked);
    }

    [Fact]
    public async Task A_frozen_database_fails_writes_in_time_and_works_again_afterwards()
    {
        AuditRecord One(string id) => Record(1, "user:alice", ["agent:invoice-assistant"], "invoices.get", DecisionOutcome.Permit) with { DecisionId = id };
        await _sink.AppendAsync(One("dec_before"), Ct);

        await _pg.PauseAsync(Ct);   // connections stay open, nothing answers
        try
        {
            var first = _sink.AppendAsync(One("dec_frozen"), Ct).AsTask();
            await Task.Delay(TimeSpan.FromSeconds(6), Ct);
            var clock = System.Diagnostics.Stopwatch.StartNew();
            await Assert.ThrowsAsync<TimeoutException>(() => _sink.AppendAsync(One("dec_next"), Ct).AsTask());
            Assert.True(clock.Elapsed < TimeSpan.FromSeconds(1), $"a record behind a stuck batch waited {clock.Elapsed}");
            await Assert.ThrowsAnyAsync<Exception>(() => first.WaitAsync(TimeSpan.FromSeconds(12), Ct));
            Assert.True(first.IsFaulted, "the stuck batch never failed");
        }
        finally { await _pg.UnpauseAsync(CancellationToken.None); }

        AuditRecord? after = null;
        for (var i = 0; i < 20 && after is null; i++)
        {
            try { after = await _sink.AppendAsync(One($"dec_after{i}"), Ct); }
            catch (Exception ex) when (ex is TimeoutException or NpgsqlException) { await Task.Delay(500, Ct); }
        }
        Assert.NotNull(after);
        var verified = await _sink.VerifyAsync(Ct);
        Assert.True(verified.Valid, verified.Message);
    }

    [Fact]
    public async Task Tenants_get_their_own_chains_after_the_shared_one_from_before()
    {
        // Two records from before P3.9: one chain across tenants, no tenant_seq.
        var a = AuditHasher.Seal(Record(1, "user:alice", ["agent:invoice-assistant"], "invoices.get", DecisionOutcome.Permit), 1, AuditHasher.Genesis);
        var b = AuditHasher.Seal(Record(2, "user:bob", ["agent:support-copilot"], "kb.search", DecisionOutcome.Permit), 2, a.Hash);
        foreach (var r in new[] { a, b })
        {
            await using var cmd = _db.CreateCommand("""
                INSERT INTO decision_audit (seq, decision_id, ts, tenant, subject, tool, decision, prev_hash, hash, payload, agent)
                VALUES (@s, @id, @ts, @t, @sub, @tool, @d, @p, @h, @payload, '')
                """);
            cmd.Parameters.AddWithValue("s", r.Sequence); cmd.Parameters.AddWithValue("id", r.DecisionId);
            cmd.Parameters.AddWithValue("ts", r.Timestamp.UtcDateTime); cmd.Parameters.AddWithValue("t", r.Tenant);
            cmd.Parameters.AddWithValue("sub", r.Subject); cmd.Parameters.AddWithValue("tool", r.Tool);
            cmd.Parameters.AddWithValue("d", r.Decision.ToString()); cmd.Parameters.AddWithValue("p", r.PrevHash);
            cmd.Parameters.AddWithValue("h", r.Hash); cmd.Parameters.AddWithValue("payload", AuditHasher.Serialize(r));
            await cmd.ExecuteNonQueryAsync(Ct);
        }

        var c3 = await _sink.AppendAsync(Record(3, "user:alice", ["agent:invoice-assistant"], "invoices.get", DecisionOutcome.Permit), Ct);
        var f4 = await _sink.AppendAsync(Record(4, "user:erin", ["agent:report-bot"], "ledger.read", DecisionOutcome.Permit) with { Tenant = "fabrikam" }, Ct);
        var c5 = await _sink.AppendAsync(Record(5, "user:alice", ["agent:invoice-assistant"], "invoices.get", DecisionOutcome.Deny), Ct);
        var f6 = await _sink.AppendAsync(Record(6, "user:erin", ["agent:report-bot"], "ledger.read", DecisionOutcome.Deny) with { Tenant = "fabrikam" }, Ct);

        Assert.Equal((3L, 1L, AuditHasher.Genesis), (c3.Sequence, c3.TenantSequence!.Value, c3.PrevHash));
        Assert.Equal((1L, AuditHasher.Genesis), (f4.TenantSequence!.Value, f4.PrevHash));
        Assert.Equal((c3.Hash, f4.Hash), (c5.PrevHash, f6.PrevHash));

        var all = await _sink.VerifyAsync(Ct);
        Assert.True(all.Valid, all.Message);
        Assert.Equal(6, all.RecordsChecked);
        Assert.Equal(2, (await _sink.VerifyAsync("fabrikam", Ct)).RecordsChecked);
        Assert.True((await _sink.CheckAsync(b.DecisionId, Ct))!.Valid);          // the shared chain's last record: no next
        Assert.True((await _sink.CheckAsync(f4.DecisionId, Ct))!.Valid);         // first of fabrikam's chain, linked to f6
        Assert.True((await _sink.CheckAsync(c5.DecisionId, Ct))!.LinkedToPrevious);
        Assert.Equal([f6.DecisionId, f4.DecisionId],
            (await _sink.SearchAsync(new AuditQuery { Tenants = ["fabrikam"] }, Ct)).Items.Select(r => r.DecisionId));

        // Tampering with one tenant's record breaks its chain.
        await using (var cmd = _db.CreateCommand("UPDATE decision_audit SET payload = replace(payload, 'ledger.read', 'payments.pay') WHERE decision_id = @id"))
        {
            cmd.Parameters.AddWithValue("id", f4.DecisionId);
            await cmd.ExecuteNonQueryAsync(Ct);
        }
        Assert.False((await _sink.VerifyAsync("fabrikam", Ct)).Valid);
        Assert.False((await _sink.VerifyAsync(Ct)).Valid);
    }

    [Fact]
    public async Task The_full_check_gives_the_same_answer_whatever_the_page_size()
    {
        // Two tenants taking turns: a chain's neighbours are never next to each other, and often on different pages.
        for (var i = 1; i <= 12; i++)
            await _sink.AppendAsync(Record(i, "user:alice", [], "invoices.get", DecisionOutcome.Permit) with { Tenant = i % 2 == 0 ? "fabrikam" : "contoso" }, Ct);
        async Task ExpectAsync(AuditVerification all, AuditVerification fabrikam)
        {
            foreach (var size in new[] { 1, 2, 5, 6, 12, 1000 })   // 6 and 12: the last page is exactly full
            {
                await using var reader = new PostgresAuditSink(_db, NullLogger<PostgresAuditSink>.Instance, verifyPage: size);
                Assert.Equal((size, all), (size, await reader.VerifyAsync(Ct)));
                Assert.Equal((size, fabrikam), (size, await reader.VerifyAsync("fabrikam", Ct)));
            }
        }
        async Task SqlAsync(string sql) { await using var cmd = _db.CreateCommand(sql); await cmd.ExecuteNonQueryAsync(Ct); }
        static AuditVerification Broken(long n, long at) => new(false, n, at, $"Chain broken at sequence {at}.");
        var intact = new AuditVerification(true, 6, null, "Chain intact.");

        await ExpectAsync(new(true, 12, null, "2 chains intact."), intact);
        Assert.Equal(new AuditVerification(true, 0, null, "No records yet."), await _sink.VerifyAsync("nobody", Ct));

        await SqlAsync("UPDATE decision_audit SET payload = 'x' || payload WHERE seq = 8");             // no longer JSON
        await ExpectAsync(Broken(8, 8), Broken(4, 8));
        await SqlAsync("UPDATE decision_audit SET payload = substr(payload, 2) WHERE seq = 8");
        await ExpectAsync(new(true, 12, null, "2 chains intact."), intact);
        await SqlAsync("DELETE FROM decision_audit WHERE seq = 7");                                    // contoso's: only its chain breaks
        await ExpectAsync(Broken(8, 9), intact);
    }

    [Fact]
    public async Task The_full_check_ends_and_holds_while_records_keep_coming()
    {
        await FillAsync();
        await using var reader = new PostgresAuditSink(_db, NullLogger<PostgresAuditSink>.Instance, verifyPage: 1);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var writing = Task.Run(async () =>
        {
            var n = 100;
            while (!stop.IsCancellationRequested) await _sink.AppendAsync(Record(n++, "user:bob", ["agent:support-copilot"], "kb.search", DecisionOutcome.Permit), Ct);
            return n;
        }, Ct);
        try
        {
            for (var i = 0; i < 5; i++)
            {
                // One record a page: slower than the writer, so without an end it would never catch up.
                var r = await reader.VerifyAsync(Ct).AsTask().WaitAsync(TimeSpan.FromSeconds(30), Ct);
                Assert.True(r.Valid, r.Message);
                Assert.True(r.RecordsChecked >= 5);
            }
        }
        finally { await stop.CancelAsync(); await writing; }
    }

    [Fact]
    public async Task The_feed_reads_oldest_first_from_a_sequence_for_the_siem_export()
    {
        await FillAsync();
        var page = await _sink.AfterAsync(2, 2, Ct);
        Assert.Equal(["dec_3", "dec_4"], page.Select(r => r.DecisionId));
        Assert.Equal(page[0].Hash, page[1].PrevHash); // the SIEM can follow the chain across records
        Assert.Equal(["dec_5"], (await _sink.AfterAsync(4, 10, Ct)).Select(r => r.DecisionId));
        Assert.Empty(await _sink.AfterAsync(5, 10, Ct));
    }

    [Fact]
    public async Task Search_filters_and_pages_like_the_in_memory_store()
    {
        await FillAsync();
        async Task<string[]> Ids(AuditQuery q) => (await _sink.SearchAsync(q, Ct)).Items.Select(r => r.DecisionId).ToArray();

        Assert.Equal(["dec_5", "dec_2", "dec_1"], await Ids(new() { Agent = "invoice-assistant" }));
        Assert.Equal(["dec_4"], await Ids(new() { Agent = "report-bot" }));
        Assert.Equal(["dec_3"], await Ids(new() { Subject = "bob" }));
        Assert.Equal(["dec_5", "dec_2"], await Ids(new() { ApprovalId = "apr_9" }));
        Assert.Equal(["dec_4"], await Ids(new() { Tool = "invoices.get", Outcome = DecisionOutcome.Deny }));
        Assert.Equal(["dec_3", "dec_2"], await Ids(new() { From = T0.AddMinutes(2), To = T0.AddMinutes(4) }));

        var first = await _sink.SearchAsync(new() { Limit = 2 }, Ct);
        Assert.Equal(["dec_5", "dec_4"], first.Items.Select(r => r.DecisionId));
        Assert.Equal(4L, first.Next);
        var rest = await _sink.SearchAsync(new() { Limit = 2, Before = 2 }, Ct);
        Assert.Equal(["dec_1"], rest.Items.Select(r => r.DecisionId));
        Assert.Null(rest.Next);
    }

    [Fact]
    public async Task A_record_is_checked_against_its_neighbours_and_an_edited_row_is_caught()
    {
        await FillAsync();
        Assert.Equal((true, (bool?)true), ((await _sink.CheckAsync("dec_3", Ct))!.Valid, (await _sink.CheckAsync("dec_3", Ct))!.LinkedToNext));
        Assert.Null((await _sink.CheckAsync("dec_5", Ct))!.LinkedToNext);
        Assert.Null(await _sink.CheckAsync("dec_404", Ct));

        await using (var edit = _db.CreateCommand("UPDATE decision_audit SET payload = replace(payload, '\"Deny\"', '\"Permit\"') WHERE decision_id = 'dec_4'"))
            await edit.ExecuteNonQueryAsync(Ct);
        var check = (await _sink.CheckAsync("dec_4", Ct))!;
        Assert.False(check.HashValid);
        Assert.False((await _sink.VerifyAsync(Ct)).Valid);
    }

    [Fact]
    public async Task Records_written_before_the_new_columns_are_backfilled_on_start()
    {
        await FillAsync();
        await using (var wipe = _db.CreateCommand("UPDATE decision_audit SET agent = NULL, approval_id = NULL"))
            await wipe.ExecuteNonQueryAsync(Ct);
        await _sink.StartAsync(Ct);  // what a restart after upgrading does

        Assert.Equal(3, (await _sink.SearchAsync(new() { Agent = "agent:invoice-assistant" }, Ct)).Items.Count);
        Assert.Single((await _sink.SearchAsync(new() { Agent = "agent:report-bot" }, Ct)).Items);
        Assert.Equal(2, (await _sink.SearchAsync(new() { ApprovalId = "apr_9" }, Ct)).Items.Count);
    }
}
