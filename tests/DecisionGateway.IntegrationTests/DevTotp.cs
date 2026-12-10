using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace DecisionGateway.IntegrationTests;

/// <summary>DEVELOPMENT ONLY: the TOTP code (RFC 6238, SHA-1, 6 digits, 30 s) for a seeded dev secret, as Keycloak checks it.</summary>
public static class DevTotp
{
    public static string Code(string secret, DateTimeOffset at)
    {
        Span<byte> counter = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(counter, at.ToUnixTimeSeconds() / 30);
        var hash = HMACSHA1.HashData(Encoding.UTF8.GetBytes(secret), counter);
        var offset = hash[^1] & 0x0f;
        var value = (BinaryPrimitives.ReadInt32BigEndian(hash.AsSpan(offset, 4)) & 0x7fffffff) % 1_000_000;
        return value.ToString("D6");
    }
}
