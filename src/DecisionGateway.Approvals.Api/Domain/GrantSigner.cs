using System.Security.Cryptography;
using DecisionGateway.Abstractions;
using DecisionGateway.Approvals.Api.Data;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace DecisionGateway.Approvals.Api.Domain;

/// <summary><c>Approvals:Grants</c>: how approval grants are signed and how long they are accepted.</summary>
public sealed class GrantOptions
{
    public const string Section = "Approvals:Grants";
    public string Issuer { get; set; } = "https://approvals.decision-gateway.local";
    public string Audience { get; set; } = "decision-gateway";

    /// <summary>How long after approval the agent has to resume the call.</summary>
    public int LifetimeMinutes { get; set; } = 15;

    /// <summary>Folder for the PEM signing key, so grants survive a restart. Empty: an ephemeral key (tests).</summary>
    public string KeysPath { get; set; } = "";
}

/// <summary>
/// Signs approval grants with the approval service's own RSA key (ADR 0004), never the STS's, and publishes the
/// public key as JWKS for the decision service.
/// </summary>
public sealed class GrantSigner
{
    public const string TokenType = "approval+jwt";
    private readonly RsaSecurityKey _key;
    private readonly GrantOptions _o;

    public GrantSigner(IOptions<GrantOptions> options, ILogger<GrantSigner> logger)
    {
        _o = options.Value;
        if (string.IsNullOrWhiteSpace(_o.KeysPath))
        {
            _key = new RsaSecurityKey(RSA.Create(2048)) { KeyId = "ephemeral-" + Guid.NewGuid().ToString("N")[..8] };
            logger.LogWarning("Approvals:Grants:KeysPath is not set; using an ephemeral signing key.");
            return;
        }
        Directory.CreateDirectory(_o.KeysPath);
        var file = new DirectoryInfo(_o.KeysPath).GetFiles("grant-key-*.pem").OrderByDescending(f => f.CreationTimeUtc).FirstOrDefault();
        var rsa = RSA.Create(2048);
        if (file is null)
        {
            var kid = Guid.NewGuid().ToString("N")[..16];
            var path = Path.Combine(_o.KeysPath, $"grant-key-{kid}.pem");
            File.WriteAllText(path, rsa.ExportPkcs8PrivateKeyPem());
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            _key = new RsaSecurityKey(rsa) { KeyId = kid };
            logger.LogInformation("Created grant signing key {Kid}", kid);
        }
        else
        {
            rsa.ImportFromPem(File.ReadAllText(file.FullName));
            _key = new RsaSecurityKey(rsa) { KeyId = Path.GetFileNameWithoutExtension(file.Name)["grant-key-".Length..] };
        }
    }

    public TimeSpan Lifetime => TimeSpan.FromMinutes(Math.Clamp(_o.LifetimeMinutes, 1, 24 * 60));

    public string Sign(ApprovalRow row)
    {
        var claims = new Dictionary<string, object>
        {
            ["jti"] = row.GrantJti!,
            ["approval_id"] = row.Id,
            ["tid"] = row.Tenant,
            ["sub"] = row.Subject,
            ["agents"] = row.Actors,
            ["tool"] = row.Tool,
            ["args_hash"] = row.ArgumentsHash,
            ["approved_by"] = row.DecidedBy!
        };
        // A confirmation on the user's device (CIBA) stands in for step-up; an approval requested after step-up was met
        // carries it, so the approver's time doesn't count against the step-up window.
        if (row.Kind == ApprovalKind.Confirmation) claims["kind"] = "confirmation";
        else if (row.StepUpMet) claims["step_up"] = true;
        return Create(row, claims);
    }

    private string Create(ApprovalRow row, Dictionary<string, object> claims) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Issuer = _o.Issuer,
        Audience = _o.Audience,
        TokenType = TokenType,
        IssuedAt = row.DecidedAt!.Value.UtcDateTime,
        NotBefore = row.DecidedAt!.Value.UtcDateTime,
        Expires = row.GrantExpiresAt!.Value.UtcDateTime,
        Claims = claims,
        SigningCredentials = new SigningCredentials(_key, SecurityAlgorithms.RsaSha256)
    });

    public object Jwks()
    {
        var p = _key.Rsa.ExportParameters(false);
        return new { keys = new[] { new { kty = "RSA", use = "sig", alg = "RS256", kid = _key.KeyId,
            n = Base64UrlEncoder.Encode(p.Modulus), e = Base64UrlEncoder.Encode(p.Exponent) } } };
    }
}
