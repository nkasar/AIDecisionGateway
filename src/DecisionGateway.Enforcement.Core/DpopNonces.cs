using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Enforcement.Core;

public sealed class DpopNonceOptions
{
    public const string Section = "Gateway:Dpop:Nonce";

    /// <summary>Proofs must carry a nonce this service issued (RFC 9449 section 8), so one signed in advance is useless.</summary>
    public bool Required { get; set; }

    /// <summary>
    /// The secret the nonces are made with: the same on every replica, so a nonce from one works at all of them.
    /// Unset: a random key for this process (one replica only).
    /// </summary>
    public string? Key { get; set; }

    /// <summary>How long a nonce is current; the previous window's nonce is accepted too.</summary>
    public int WindowSeconds { get; set; } = 300;
}

/// <summary>
/// Stateless DPoP nonces (P3.7): the nonce for a time window is an HMAC of the window number, so any replica that shares
/// the key can issue and check them without storing anything. A proof is accepted with the current or previous window's
/// nonce, so a client that just fetched one is never refused at a window boundary.
/// </summary>
public sealed class DpopNonces
{
    private readonly byte[] _key;
    private readonly long _window;
    private readonly TimeProvider _clock;

    public DpopNonces(IOptions<DpopNonceOptions> options, TimeProvider clock)
    {
        var o = options.Value;
        Required = o.Required;
        _key = string.IsNullOrEmpty(o.Key) ? RandomNumberGenerator.GetBytes(32) : SHA256.HashData(Encoding.UTF8.GetBytes(o.Key));
        _window = Math.Max(10, o.WindowSeconds);
        _clock = clock;
    }

    public bool Required { get; }

    public string Current() => For(WindowNow());

    public bool IsValid(string? nonce)
    {
        if (string.IsNullOrEmpty(nonce) || nonce.Length > 64) return false;
        var now = WindowNow();
        var bytes = Encoding.ASCII.GetBytes(nonce);
        return CryptographicOperations.FixedTimeEquals(bytes, Encoding.ASCII.GetBytes(For(now)))
            || CryptographicOperations.FixedTimeEquals(bytes, Encoding.ASCII.GetBytes(For(now - 1)));
    }

    private long WindowNow() => _clock.GetUtcNow().ToUnixTimeSeconds() / _window;

    private string For(long window)
    {
        Span<byte> w = stackalloc byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(w, window);
        var mac = HMACSHA256.HashData(_key, w);
        return Convert.ToBase64String(mac, 0, 18).Replace('+', '-').Replace('/', '_');   // 24 characters
    }
}
