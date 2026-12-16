using System.Text.Json;

namespace DecisionGateway.Samples.MockSiem;

/// <summary>What a SIEM would check per stream: nothing missing, nothing twice, and the source's hash chain intact.</summary>
public sealed class StreamLedger
{
    public string Stream { get; init; } = "";
    public long Position { get; set; }
    /// <summary>
    /// The last hash of each hash chain in the stream. The decision audit has one chain per tenant (P3.9): a record with
    /// a <c>tenantSequence</c> follows its tenant's previous record; one without it, the shared chain from before.
    /// Other streams have one chain.
    /// </summary>
    public Dictionary<string, string?> LastHashes { get; } = new(StringComparer.Ordinal);
    public long Records { get; set; }
    public long Batches { get; set; }
    public long Duplicates { get; set; }
    /// <summary>Where this SIEM started listening (a stream first seen part way).</summary>
    public long? JoinedAfter { get; set; }
    public List<string> Gaps { get; } = [];
    public List<long> ChainBreaks { get; } = [];
    public DateTimeOffset? LastBatchAt { get; set; }
}

public sealed record BatchResult(bool Accepted, int New, int Duplicates, string? Gap, IReadOnlyList<long> ChainBreaks);

/// <summary>Applies verified batches to the per-stream ledgers.</summary>
public sealed class SiemLedger(TimeProvider clock)
{
    private readonly Lock _gate = new();
    private readonly Dictionary<string, StreamLedger> _streams = [];
    public long Rejected { get; private set; }
    public List<string> Rejections { get; } = [];

    public void Reject(string why)
    {
        lock (_gate)
        {
            Rejected++;
            Rejections.Add(why);
            if (Rejections.Count > 50) Rejections.RemoveAt(0);
        }
    }

    /// <summary>A batch whose signature was checked: <c>{stream, batch, after, last, records:[{position, data}]}</c>.</summary>
    public BatchResult Apply(JsonElement batch)
    {
        var stream = batch.GetProperty("stream").GetString()!;
        var after = batch.GetProperty("after").GetInt64();
        lock (_gate)
        {
            if (!_streams.TryGetValue(stream, out var s))
                _streams[stream] = s = new StreamLedger { Stream = stream, Position = after, JoinedAfter = after > 0 ? after : null };
            string? gap = null;
            if (after > s.Position)
            {
                gap = $"{s.Position + 1}..{after}";
                s.Gaps.Add(gap);
                s.LastHashes.Clear(); // the chains can't be followed across what is missing
            }
            int fresh = 0, dupes = 0;
            var breaks = new List<long>();
            foreach (var r in batch.GetProperty("records").EnumerateArray())
            {
                var position = r.GetProperty("position").GetInt64();
                if (position <= s.Position) { dupes++; continue; }
                var data = r.GetProperty("data");
                var prev = data.TryGetProperty("prevHash", out var p) ? p.GetString() : null;
                var chain = data.TryGetProperty("tenantSequence", out var ts) && ts.ValueKind == JsonValueKind.Number
                    && data.TryGetProperty("tenant", out var t) ? t.GetString() ?? "" : "";
                if (s.LastHashes.GetValueOrDefault(chain) is { } last && prev != last) breaks.Add(position);
                s.LastHashes[chain] = data.TryGetProperty("hash", out var h) ? h.GetString() : null;
                s.Position = position;
                fresh++;
            }
            s.Records += fresh;
            s.Duplicates += dupes;
            s.ChainBreaks.AddRange(breaks);
            s.Batches++;
            s.LastBatchAt = clock.GetUtcNow();
            return new BatchResult(true, fresh, dupes, gap, breaks);
        }
    }

    public object Stats()
    {
        lock (_gate)
            return new
            {
                rejected = Rejected,
                rejections = Rejections.ToArray(),
                streams = _streams.Values.OrderBy(s => s.Stream).Select(s => new
                {
                    s.Stream, s.Position, s.Records, s.Batches, s.Duplicates, s.JoinedAfter,
                    gaps = s.Gaps.ToArray(), chainBreaks = s.ChainBreaks.ToArray(), s.LastBatchAt
                }).ToArray()
            };
    }
}
