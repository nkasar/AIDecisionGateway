using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace DecisionGateway.SiemExport;

/// <summary>
/// Signs batches with the exporter's own P-256 key (ES256) and publishes the public key as JWKS, so the SIEM can check
/// that a batch came from the gateway and wasn't changed on the way.
/// </summary>
public sealed class BatchSigner
{
    public const string TokenType = "siem-batch+jws";
    private readonly ECDsaSecurityKey _key;

    public BatchSigner(IOptions<SiemExportOptions> options, ILogger<BatchSigner> logger)
    {
        var path = options.Value.KeysPath;
        var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        if (string.IsNullOrWhiteSpace(path))
        {
            _key = new ECDsaSecurityKey(ec) { KeyId = "ephemeral-" + Guid.NewGuid().ToString("N")[..8] };
            logger.LogWarning("SiemExport:KeysPath is not set; using an ephemeral signing key.");
            return;
        }
        Directory.CreateDirectory(path);
        var file = new DirectoryInfo(path).GetFiles("siem-key-*.pem").OrderByDescending(f => f.CreationTimeUtc).FirstOrDefault();
        if (file is null)
        {
            var kid = Guid.NewGuid().ToString("N")[..16];
            var pem = Path.Combine(path, $"siem-key-{kid}.pem");
            File.WriteAllText(pem, ec.ExportPkcs8PrivateKeyPem());
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(pem, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            _key = new ECDsaSecurityKey(ec) { KeyId = kid };
            logger.LogInformation("Created SIEM batch signing key {Kid}", kid);
        }
        else
        {
            ec.ImportFromPem(File.ReadAllText(file.FullName));
            _key = new ECDsaSecurityKey(ec) { KeyId = Path.GetFileNameWithoutExtension(file.Name)["siem-key-".Length..] };
        }
    }

    public string KeyId => _key.KeyId;

    /// <summary>A compact JWS over <paramref name="payload"/> (a JSON object).</summary>
    public string Sign(string payload) => new JsonWebTokenHandler().CreateToken(payload,
        new SigningCredentials(_key, SecurityAlgorithms.EcdsaSha256),
        new Dictionary<string, object> { [JwtHeaderParameterNames.Typ] = TokenType });

    public object Jwks()
    {
        var jwk = JsonWebKeyConverter.ConvertFromECDsaSecurityKey(_key);
        return new { keys = new[] { new { kty = jwk.Kty, crv = jwk.Crv, x = jwk.X, y = jwk.Y, kid = jwk.Kid, use = "sig", alg = "ES256" } } };
    }
}
