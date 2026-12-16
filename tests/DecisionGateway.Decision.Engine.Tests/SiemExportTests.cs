using System.Net;
using System.Text;
using System.Text.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.Infrastructure.Audit;
using DecisionGateway.Samples.MockSiem;
using DecisionGateway.SiemExport;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>SIEM export (P3.6): signed batches, positions that survive a restart, and outages that lose nothing.</summary>
public sealed class SiemExportTests : IDisposable
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "dg-siem-" + Guid.NewGuid().ToString("N")[..8]);

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    // ---------------- stand-ins ----------------

    /// <summary>The decision audit as the exporter reads it (what <c>GET /v1/audit/feed</c> serves).</summary>
    private sealed class AuditSource(InMemoryAuditSink audit) : ISiemSource
    {
        public string Stream => "decisions";
        public bool Down { get; set; }

        public async Task<IReadOnlyList<SourceRecord>> ReadAsync(long after, int limit, CancellationToken ct)
        {
            if (Down) throw new HttpRequestException("decisions: the decision service answered 503.");
            var records = await audit.AfterAsync(after, limit, ct);
            return [.. records.Select(r => new SourceRecord(r.Sequence, JsonSerializer.SerializeToElement(r, Web)))];
        }
    }

    /// <summary>The webhook: the mock SIEM's checks (signature from the exporter's JWKS, then its ledger).</summary>
    private sealed class SiemWebhook(BatchSigner signer, SiemLedger ledger) : HttpMessageHandler
    {
        public bool Down { get; set; }
        public List<(string Stream, long Batch)> Received { get; } = [];
        public string? Tamper { get; set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (Down) return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            var jws = await request.Content!.ReadAsStringAsync(ct);
            if (Tamper is not null) jws = Tamper;
            var result = await new JsonWebTokenHandler().ValidateTokenAsync(jws, new TokenValidationParameters
            {
                ValidIssuer = "https://siem-export.decision-gateway.local", ValidateAudience = false, ValidateLifetime = false,
                RequireExpirationTime = false, ValidTypes = [BatchSigner.TokenType], ValidAlgorithms = [SecurityAlgorithms.EcdsaSha256],
                IssuerSigningKeys = new JsonWebKeySet(JsonSerializer.Serialize(signer.Jwks())).GetSigningKeys()
            });
            if (!result.IsValid)
            {
                ledger.Reject(result.Exception?.Message ?? "invalid");
                return new HttpResponseMessage(HttpStatusCode.BadRequest);
            }
            using var doc = JsonDocument.Parse(Base64UrlEncoder.Decode(((JsonWebToken)result.SecurityToken).EncodedPayload));
            Received.Add((doc.RootElement.GetProperty("stream").GetString()!, doc.RootElement.GetProperty("batch").GetInt64()));
            ledger.Apply(doc.RootElement);
            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }

    private sealed class Clients(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private SiemExportOptions Options(int batchSize = 3) => new()
    {
        WebhookUrl = "http://siem.test/ingest", BatchSize = batchSize, StatePath = Path.Combine(_dir, "state"), KeysPath = Path.Combine(_dir, "keys")
    };

    private static SiemExporter Exporter(ISiemSource source, ExportState state, BatchSigner signer, HttpMessageHandler webhook, SiemExportOptions o) =>
        new([source], state, signer, new Clients(webhook), Microsoft.Extensions.Options.Options.Create(o), TimeProvider.System,
            NullLogger<SiemExporter>.Instance, new ServiceCollection().AddMetrics().BuildServiceProvider().GetRequiredService<System.Diagnostics.Metrics.IMeterFactory>());

    private static async Task<InMemoryAuditSink> Audit(int records)
    {
        var audit = new InMemoryAuditSink();
        for (var i = 0; i < records; i++) await Append(audit, i);
        return audit;
    }

    private static ValueTask<AuditRecord> Append(InMemoryAuditSink audit, int i) => audit.AppendAsync(new AuditRecord
    {
        DecisionId = $"dec_{i:D4}", Timestamp = DateTimeOffset.UtcNow, Tenant = "contoso", Subject = "user:alice",
        Actors = ["agent:invoice-assistant"], Tool = "invoices.get", ArgumentsHash = "h", Decision = DecisionOutcome.Permit
    });

    private static async Task Drain(SiemExporter exporter, ISiemSource source)
    {
        while (await exporter.ExportOnceAsync(source, Ct)) { }
    }

    // ---------------- tests ----------------

    [Fact]
    public async Task Every_record_reaches_the_siem_signed_in_order_in_batches()
    {
        var o = Options();
        var signer = new BatchSigner(Microsoft.Extensions.Options.Options.Create(o), NullLogger<BatchSigner>.Instance);
        var ledger = new SiemLedger(TimeProvider.System);
        var webhook = new SiemWebhook(signer, ledger);
        var source = new AuditSource(await Audit(7));
        var exporter = Exporter(source, new ExportState(Microsoft.Extensions.Options.Options.Create(o)), signer, webhook, o);

        await Drain(exporter, source);

        Assert.Equal([("decisions", 1L), ("decisions", 2L), ("decisions", 3L)], webhook.Received); // 3 + 3 + 1
        var stats = JsonSerializer.SerializeToElement(ledger.Stats(), Web);
        var stream = stats.GetProperty("streams")[0];
        Assert.Equal((7L, 7L, 0, 0), (stream.GetProperty("position").GetInt64(), stream.GetProperty("records").GetInt64(),
            stream.GetProperty("gaps").GetArrayLength(), stream.GetProperty("chainBreaks").GetArrayLength()));
        Assert.Equal(0, stats.GetProperty("rejected").GetInt64());
        Assert.Equal(7, Assert.Single(exporter.Status()).Position);
    }

    [Fact]
    public async Task While_the_siem_is_down_nothing_moves_and_afterwards_nothing_is_missing()
    {
        var o = Options();
        var signer = new BatchSigner(Microsoft.Extensions.Options.Options.Create(o), NullLogger<BatchSigner>.Instance);
        var ledger = new SiemLedger(TimeProvider.System);
        var webhook = new SiemWebhook(signer, ledger);
        var audit = await Audit(2);
        var source = new AuditSource(audit);
        var state = new ExportState(Microsoft.Extensions.Options.Options.Create(o));
        var exporter = Exporter(source, state, signer, webhook, o);
        await Drain(exporter, source);

        webhook.Down = true;
        for (var i = 2; i < 6; i++) await Append(audit, i);
        await Assert.ThrowsAsync<HttpRequestException>(() => exporter.ExportOnceAsync(source, Ct));
        await Assert.ThrowsAsync<HttpRequestException>(() => exporter.ExportOnceAsync(source, Ct));
        Assert.Equal(new StreamPosition(2, 1), state.Get("decisions"));

        webhook.Down = false;
        await Drain(exporter, source);

        Assert.Equal([1L, 2L, 3L], webhook.Received.Select(r => r.Batch)); // batch 2 was retried, not skipped
        var s = JsonSerializer.SerializeToElement(ledger.Stats(), Web).GetProperty("streams")[0];
        Assert.Equal((6L, 0, 0L), (s.GetProperty("position").GetInt64(), s.GetProperty("gaps").GetArrayLength(), s.GetProperty("duplicates").GetInt64()));
    }

    [Fact]
    public async Task A_source_that_is_down_is_retried_from_the_same_place()
    {
        var o = Options();
        var signer = new BatchSigner(Microsoft.Extensions.Options.Options.Create(o), NullLogger<BatchSigner>.Instance);
        var webhook = new SiemWebhook(signer, new SiemLedger(TimeProvider.System));
        var source = new AuditSource(await Audit(2)) { Down = true };
        var state = new ExportState(Microsoft.Extensions.Options.Options.Create(o));
        var exporter = Exporter(source, state, signer, webhook, o);

        await Assert.ThrowsAsync<HttpRequestException>(() => exporter.ExportOnceAsync(source, Ct));
        source.Down = false;
        await Drain(exporter, source);

        Assert.Equal(new StreamPosition(2, 1), state.Get("decisions"));
    }

    [Fact]
    public async Task A_restarted_exporter_resumes_where_it_stopped_with_the_same_key()
    {
        var o = Options();
        var signer = new BatchSigner(Microsoft.Extensions.Options.Options.Create(o), NullLogger<BatchSigner>.Instance);
        var ledger = new SiemLedger(TimeProvider.System);
        var audit = await Audit(4);
        var source = new AuditSource(audit);
        await Drain(Exporter(source, new ExportState(Microsoft.Extensions.Options.Options.Create(o)), signer, new SiemWebhook(signer, ledger), o), source);

        for (var i = 4; i < 8; i++) await Append(audit, i);
        var restarted = new BatchSigner(Microsoft.Extensions.Options.Options.Create(o), NullLogger<BatchSigner>.Instance);
        var state = new ExportState(Microsoft.Extensions.Options.Options.Create(o));
        Assert.Equal((signer.KeyId, new StreamPosition(4, 2)), (restarted.KeyId, state.Get("decisions")));
        var webhook = new SiemWebhook(restarted, ledger);
        await Drain(Exporter(source, state, restarted, webhook, o), source);

        Assert.Equal([3L, 4L], webhook.Received.Select(r => r.Batch));
        var s = JsonSerializer.SerializeToElement(ledger.Stats(), Web).GetProperty("streams")[0];
        Assert.Equal((8L, 8L, 0, 0), (s.GetProperty("position").GetInt64(), s.GetProperty("records").GetInt64(),
            s.GetProperty("gaps").GetArrayLength(), s.GetProperty("chainBreaks").GetArrayLength()));
    }

    [Fact]
    public async Task A_changed_batch_fails_the_signature_check()
    {
        var o = Options();
        var signer = new BatchSigner(Microsoft.Extensions.Options.Options.Create(o), NullLogger<BatchSigner>.Instance);
        var ledger = new SiemLedger(TimeProvider.System);
        var genuine = signer.Sign("""{"stream":"decisions","batch":1,"after":0,"last":1,"records":[]}""");
        var parts = genuine.Split('.');
        var forged = parts[0] + "." + Base64UrlEncoder.Encode("""{"stream":"decisions","batch":1,"after":0,"last":99,"records":[]}""") + "." + parts[2];
        var webhook = new SiemWebhook(signer, ledger) { Tamper = forged };
        var source = new AuditSource(await Audit(1));

        await Assert.ThrowsAsync<HttpRequestException>(() => Exporter(source, new ExportState(Microsoft.Extensions.Options.Options.Create(o)), signer, webhook, o)
            .ExportOnceAsync(source, Ct));

        Assert.Equal(1, ledger.Rejected);
    }

    [Fact]
    public void The_siem_drops_records_it_has_and_reports_gaps_and_broken_chains()
    {
        var ledger = new SiemLedger(TimeProvider.System);
        JsonElement Batch(long after, params (long Position, string Prev, string Hash)[] records) => JsonSerializer.SerializeToElement(new
        {
            stream = "approvals", batch = 1, after,
            records = records.Select(r => new { position = r.Position, data = new { revision = r.Position, prevHash = r.Prev, hash = r.Hash } })
        }, Web);

        ledger.Apply(Batch(0, (1, "", "a"), (2, "a", "b")));
        var overlap = ledger.Apply(Batch(1, (2, "a", "b"), (3, "b", "c")));  // sent again after a crash, with one more
        var gap = ledger.Apply(Batch(5, (6, "e", "f")));                       // 4 and 5 never arrived
        var broken = ledger.Apply(Batch(6, (7, "x", "g")));                    // 7 doesn't follow 6 in the source's chain

        Assert.Equal((1, 1), (overlap.New, overlap.Duplicates));
        Assert.Equal("4..5", gap.Gap);
        Assert.Equal([7L], broken.ChainBreaks);
    }

    [Fact]
    public void The_siem_follows_each_tenants_audit_chain_on_its_own()
    {
        var ledger = new SiemLedger(TimeProvider.System);
        object Rec(long seq, string tenant, long? tenantSequence, string prev, string hash) =>
            new { position = seq, data = new { sequence = seq, tenant, tenantSequence, prevHash = prev, hash } };
        var result = ledger.Apply(JsonSerializer.SerializeToElement(new
        {
            stream = "decisions", batch = 1, after = 0,
            records = new[]
            {
                Rec(1, "contoso", null, "g", "a"), Rec(2, "*", null, "a", "b"),          // the shared chain from before P3.9
                Rec(3, "contoso", 1, "g", "c"), Rec(4, "fabrikam", 1, "g", "d"),         // then one chain per tenant
                Rec(5, "contoso", 2, "c", "e"), Rec(6, "fabrikam", 2, "d", "f"), Rec(7, "fabrikam", 3, "e", "h")
            }
        }, new JsonSerializerOptions(JsonSerializerDefaults.Web) { DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull }));
        Assert.Equal([7L], result.ChainBreaks);   // 7 points at contoso's record, not fabrikam's
    }

    [Fact]
    public async Task The_http_source_reads_both_log_shapes_with_a_service_token()
    {
        var calls = new List<string>();
        var handler = new Routes(req =>
        {
            calls.Add($"{req.Method} {req.RequestUri!.PathAndQuery} {req.Headers.Authorization}");
            return req.RequestUri!.AbsolutePath switch
            {
                "/connect/token" => """{"access_token":"t1","expires_in":300}""",
                "/v1/audit/feed" => """{"records":[{"sequence":5,"decisionId":"dec_a"},{"sequence":6,"decisionId":"dec_b"}],"next":6}""",
                _ => """[{"revision":11,"action":"approval.requested"}]"""
            };
        });
        var options = Microsoft.Extensions.Options.Options.Create(new SiemExportOptions { TokenUrl = "http://sts.test/connect/token", ClientSecret = "x" });
        var tokens = new ServiceTokens(new Clients(handler), options, TimeProvider.System);
        var decisions = new HttpSiemSource("decisions", "http://pdp.test/v1/audit/feed", "decision-gateway", "audit.export", "sequence", new HttpClient(handler), tokens);
        var approvals = new HttpSiemSource("approvals", "http://approvals.test/v1/events?order=asc", "approvals", "approvals.read", "revision", new HttpClient(handler), tokens);

        var d = await decisions.ReadAsync(4, 100, Ct);
        var a = await approvals.ReadAsync(10, 100, Ct);

        Assert.Equal([5L, 6L], d.Select(r => r.Position));
        Assert.Equal("dec_b", d[1].Data.GetProperty("decisionId").GetString());
        Assert.Equal(11, Assert.Single(a).Position);
        Assert.Contains("GET /v1/audit/feed?after=4&limit=100 Bearer t1", calls);
        Assert.Contains("GET /v1/events?order=asc&after=10&limit=100 Bearer t1", calls);
    }

    [Fact]
    public async Task The_audit_feed_is_oldest_first_from_a_position()
    {
        var audit = await Audit(5);
        Assert.Equal([3L, 4L], (await audit.AfterAsync(2, 2, Ct)).Select(r => r.Sequence));
        Assert.Empty(await audit.AfterAsync(5, 10, Ct));
    }

    private sealed class Routes(Func<HttpRequestMessage, string> answer) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(answer(request), Encoding.UTF8, "application/json") });
    }
}
