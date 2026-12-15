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
