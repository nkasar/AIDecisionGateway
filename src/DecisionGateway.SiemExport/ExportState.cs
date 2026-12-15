using System.Text.Json;
using Microsoft.Extensions.Options;

namespace DecisionGateway.SiemExport;

/// <summary>Where a stream stands: the last position the SIEM accepted, and how many batches it has had.</summary>
public sealed record StreamPosition(long Position, long Batches);

/// <summary>
/// Each stream's position, written to a file after every batch the SIEM accepts (write to a temp file, then replace),
/// so a restart resumes where the export stopped. A crash between the SIEM's answer and the write means the batch is
/// sent again: the SIEM drops records it already has (at least once, no gaps).
/// </summary>
public sealed class ExportState
{
    private readonly string? _file;
    private readonly Lock _gate = new();
    private readonly Dictionary<string, StreamPosition> _streams;

    public ExportState(IOptions<SiemExportOptions> options)
    {
        var dir = options.Value.StatePath;
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
            _file = Path.Combine(dir, "positions.json");
        }
        _streams = _file is not null && File.Exists(_file)
            ? JsonSerializer.Deserialize<Dictionary<string, StreamPosition>>(File.ReadAllText(_file)) ?? []
            : [];
    }

    public StreamPosition Get(string stream)
    {
        lock (_gate) return _streams.GetValueOrDefault(stream) ?? new StreamPosition(0, 0);
    }

    public IReadOnlyDictionary<string, StreamPosition> All()
    {
        lock (_gate) return new Dictionary<string, StreamPosition>(_streams);
    }

    public void Set(string stream, StreamPosition position)
    {
        lock (_gate)
        {
            _streams[stream] = position;
            if (_file is null) return;
            var tmp = _file + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(_streams));
            File.Move(tmp, _file, overwrite: true);
        }
    }
}
