using System.Diagnostics.Metrics;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;

namespace DecisionGateway.SiemExport;

/// <summary>What the SIEM receives: one stream's records after <see cref="After"/>, up to and including <see cref="Last"/>.</summary>
public sealed record SiemBatch(string Iss, string Stream, long Batch, long After, long Last, int Count, DateTimeOffset ExportedAt,
    IReadOnlyList<SiemBatchRecord> Records);

public sealed record SiemBatchRecord(long Position, JsonElement Data);

/// <summary>How each stream is doing, for <c>GET /status</c>.</summary>
public sealed record StreamStatus(string Stream, long Position, long Batches, DateTimeOffset? LastSent, string? LastError, DateTimeOffset? FailingSince);

/// <summary>
/// One loop per stream: read the records after the stream's position, sign them as one batch, POST it to the SIEM,
/// and only when the SIEM accepts it move the position on. Until then the same records are sent again, with backoff,
/// so an outage of the SIEM or of a source delays the export but loses nothing.
/// </summary>
public sealed class SiemExporter(IEnumerable<ISiemSource> sources, ExportState state, BatchSigner signer, IHttpClientFactory http,
    IOptions<SiemExportOptions> options, TimeProvider clock, ILogger<SiemExporter> logger, IMeterFactory meters) : BackgroundService
{
    public const string WebhookClient = "siem-webhook";
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly Dictionary<string, StreamStatus> _status = [];
    private readonly Meter _meter = meters.Create("DecisionGateway.SiemExport");
    private Counter<long>? _batches, _records, _failures;

    public IReadOnlyList<StreamStatus> Status()
    {
        lock (_status) return [.. _status.Values.OrderBy(s => s.Stream)];
    }

    protected override Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _batches = _meter.CreateCounter<long>("gateway.siem.batches", description: "Batches the SIEM accepted");
        _records = _meter.CreateCounter<long>("gateway.siem.records", description: "Records the SIEM accepted");
        _failures = _meter.CreateCounter<long>("gateway.siem.failures", description: "Failed reads or sends (retried)");
        var list = sources.ToList();
        if (list.Count == 0) logger.LogWarning("No sources configured; nothing to export.");
        return Task.WhenAll(list.Select(s => RunAsync(s, stoppingToken)));
    }

    private async Task RunAsync(ISiemSource source, CancellationToken ct)
    {
        var o = options.Value;
        var backoff = TimeSpan.FromSeconds(1);
        var at = state.Get(source.Stream);
        Report(source.Stream, at, sent: null, error: null);
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var more = await ExportOnceAsync(source, ct);
                backoff = TimeSpan.FromSeconds(1);
                if (!more) await Task.Delay(o.PollInterval, clock, ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
            catch (Exception ex)
            {
                _failures?.Add(1, new KeyValuePair<string, object?>("stream", source.Stream));
                logger.LogWarning("SIEM export of {Stream} failed, retrying in {Delay}: {Error}", source.Stream, backoff, ex.Message);
                Report(source.Stream, state.Get(source.Stream), sent: null, error: ex.Message);
                try { await Task.Delay(backoff, clock, ct); } catch (OperationCanceledException) { return; }
                backoff = TimeSpan.FromTicks(Math.Min(backoff.Ticks * 2, o.MaxBackoff.Ticks));
            }
        }
    }

    /// <summary>Sends the next batch of <paramref name="source"/>; true when a full batch went (there may be more).</summary>
    public async Task<bool> ExportOnceAsync(ISiemSource source, CancellationToken ct)
    {
        var o = options.Value;
        var size = Math.Clamp(o.BatchSize, 1, 1000);
        var at = state.Get(source.Stream);
        var records = await source.ReadAsync(at.Position, size, ct);
        if (records.Count == 0)
        {
            Report(source.Stream, at, sent: null, error: null);
            return false;
        }
        var batch = new SiemBatch(o.Issuer, source.Stream, at.Batches + 1, at.Position, records[^1].Position, records.Count, clock.GetUtcNow(),
            [.. records.Select(r => new SiemBatchRecord(r.Position, r.Data))]);
        var jws = signer.Sign(JsonSerializer.Serialize(batch, Json));

        using var req = new HttpRequestMessage(HttpMethod.Post, o.WebhookUrl) { Content = new StringContent(jws, Encoding.ASCII, "application/jose") };
        req.Headers.Add("X-Siem-Stream", source.Stream);
        req.Headers.Add("X-Siem-Batch", batch.Batch.ToString(System.Globalization.CultureInfo.InvariantCulture));
        if (!string.IsNullOrEmpty(o.WebhookToken)) req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", o.WebhookToken);
        using var resp = await http.CreateClient(WebhookClient).SendAsync(req, ct);
        if (!resp.IsSuccessStatusCode)
            throw new HttpRequestException($"The SIEM answered {(int)resp.StatusCode} to batch {batch.Batch} of {source.Stream}.");

        var next = new StreamPosition(batch.Last, batch.Batch);
        state.Set(source.Stream, next);
        var tag = new KeyValuePair<string, object?>("stream", source.Stream);
        _batches?.Add(1, tag);
        _records?.Add(records.Count, tag);
        Report(source.Stream, next, sent: clock.GetUtcNow(), error: null);
        return records.Count == size;
    }

    private void Report(string stream, StreamPosition at, DateTimeOffset? sent, string? error)
    {
        lock (_status)
        {
            var prev = _status.GetValueOrDefault(stream);
            _status[stream] = new StreamStatus(stream, at.Position, at.Batches, sent ?? prev?.LastSent, error,
                error is null ? null : prev?.FailingSince ?? clock.GetUtcNow());
        }
    }
}
