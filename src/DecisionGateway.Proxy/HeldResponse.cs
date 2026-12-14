using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace DecisionGateway.Proxy;

/// <summary>
/// Where a tool's response is held while its output obligations are carried out (P3.4). Keeps at most the limit plus
/// one byte, and counts the rest without storing it, so an oversized result can be refused without being buffered.
/// </summary>
public sealed class HeldResponse(int limit) : Stream
{
    private readonly MemoryStream _kept = new();
    private long _length;

    public override long Length => _length;
    public bool Truncated => _length > _kept.Length;

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        var room = (int)Math.Max(0, limit + 1L - _kept.Length);
        if (room > 0) _kept.Write(buffer[..Math.Min(room, buffer.Length)]);
        _length += buffer.Length;
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct)
    {
        Write(buffer.AsSpan(offset, count));
        return Task.CompletedTask;
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
    {
        Write(buffer.Span);
        return ValueTask.CompletedTask;
    }

    public override void Flush() { }
    public override Task FlushAsync(CancellationToken ct) => Task.CompletedTask;
    public override bool CanRead => false;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Position { get => _length; set => throw new NotSupportedException(); }
    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    /// <summary>The held body as JSON (a JSON body, or text as a JSON string); not readable when it is neither.</summary>
    public static (JsonNode? Content, bool Readable) Parse(HeldResponse held, string? contentType)
    {
        if (held.Length == 0 || held.Truncated) return (null, true);   // empty, or too large: the size check decides
        var bytes = held._kept.ToArray();
        var type = contentType ?? "";
        if (type.Contains("json", StringComparison.OrdinalIgnoreCase))
        {
            try { return (JsonNode.Parse(bytes), true); }
            catch (JsonException) { return (null, false); }
        }
        if (type.StartsWith("text/", StringComparison.OrdinalIgnoreCase) || type.Length == 0)
            return (JsonValue.Create(Encoding.UTF8.GetString(bytes)), true);
        return (null, false);
    }
}
