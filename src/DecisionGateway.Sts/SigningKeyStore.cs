using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace DecisionGateway.Sts;

/// <summary>
/// RSA signing keys kept as PEM files so tokens survive restarts. The newest key signs; the JWKS
/// publishes the newest three so tokens signed just before a rotation still validate.
/// Phase 2+: move keys to Azure Key Vault / an HSM and sign remotely.
/// </summary>
public sealed class SigningKeyStore
{
    private const int PublishedKeys = 3;
    private readonly List<RsaSecurityKey> _keys; // newest first

    public SigningKeyStore(IOptions<StsOptions> options, ILogger<SigningKeyStore>? logger = null)
    {
        logger ??= NullLogger<SigningKeyStore>.Instance;
        var o = options.Value;
        if (string.IsNullOrWhiteSpace(o.KeysPath))
        {
            _keys = [NewKey()];
            logger.LogWarning("Sts:KeysPath is not set; using an ephemeral signing key (tokens die with the process).");
            return;
        }

        Directory.CreateDirectory(o.KeysPath);
        var files = new DirectoryInfo(o.KeysPath).GetFiles("key-*.pem").OrderByDescending(f => f.CreationTimeUtc).ToList();
        if (files.Count == 0 || DateTime.UtcNow - files[0].CreationTimeUtc > TimeSpan.FromDays(o.KeyRotationDays))
        {
            var key = NewKey();
            var path = Path.Combine(o.KeysPath, $"key-{key.KeyId}.pem");
            File.WriteAllText(path, key.Rsa.ExportPkcs8PrivateKeyPem());
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            files.Insert(0, new FileInfo(path));
            logger.LogInformation("Created signing key {Kid}", key.KeyId);
        }

        _keys = files.Take(PublishedKeys).Select(f =>
        {
            var rsa = RSA.Create();
            rsa.ImportFromPem(File.ReadAllText(f.FullName));
            return new RsaSecurityKey(rsa) { KeyId = Path.GetFileNameWithoutExtension(f.Name)["key-".Length..] };
        }).ToList();
        logger.LogInformation("Signing with key {Kid}; publishing {Count} key(s)", _keys[0].KeyId, _keys.Count);
    }

    public RsaSecurityKey Current => _keys[0];
    public IReadOnlyList<RsaSecurityKey> All => _keys;

    public object Jwks() => new
    {
        keys = _keys.Select(k =>
        {
            var p = k.Rsa.ExportParameters(false);
            return new { kty = "RSA", use = "sig", alg = "RS256", kid = k.KeyId,
                         n = Base64UrlEncoder.Encode(p.Modulus), e = Base64UrlEncoder.Encode(p.Exponent) };
        })
    };

    private static RsaSecurityKey NewKey() =>
        new(RSA.Create(2048)) { KeyId = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8)) };
}
