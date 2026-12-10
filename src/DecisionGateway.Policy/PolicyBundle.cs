using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace DecisionGateway.Policy;

/// <summary>
/// A policy bundle: the Cedar schema and policies as one JSON file (<c>bundle.json</c>), signed as a blob
/// (<c>bundle.json.sig</c>). <see cref="Digest"/> covers the schema and policies only, so the same sources always
/// give the same digest whatever the version label.
/// </summary>
public sealed record PolicyBundle
{
    public const string FormatName = "gateway-policy-bundle/1";
    public const string SchemaFile = "schema.cedarschema";

    public string Format { get; init; } = FormatName;
    public required string Version { get; init; }
    public required string Digest { get; init; }
    public DateTimeOffset CreatedAt { get; init; }

    /// <summary>Where it was built from, e.g. a git commit.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Source { get; init; }

    public required string Schema { get; init; }

    /// <summary>File name to Cedar text, sorted by name.</summary>
    public required SortedDictionary<string, string> Policies { get; init; }

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    public static string ComputeDigest(string schema, IReadOnlyDictionary<string, string> policies)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        void Add(string s)
        {
            var bytes = Encoding.UTF8.GetBytes(s.ReplaceLineEndings("\n"));
            sha.AppendData(BitConverter.GetBytes((long)bytes.Length));
            sha.AppendData(bytes);
        }
        Add(schema);
        foreach (var (name, text) in policies.OrderBy(p => p.Key, StringComparer.Ordinal))
        {
            Add(name);
            Add(text);
        }
        return "sha256:" + Convert.ToHexStringLower(sha.GetHashAndReset());
    }

    /// <summary>Reads <c>schema.cedarschema</c> and every <c>*.cedar</c> file directly in <paramref name="directory"/>.</summary>
    public static PolicyBundle FromDirectory(string directory, string? version = null, string? source = null, DateTimeOffset? createdAt = null)
    {
        var schemaPath = Path.Combine(directory, SchemaFile);
        if (!File.Exists(schemaPath)) throw new FileNotFoundException($"No {SchemaFile} in {directory}", schemaPath);
        var schema = File.ReadAllText(schemaPath).ReplaceLineEndings("\n");
        var policies = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (var file in Directory.EnumerateFiles(directory, "*.cedar"))
            policies[Path.GetFileName(file)] = File.ReadAllText(file).ReplaceLineEndings("\n");
        var digest = ComputeDigest(schema, policies);
        return new PolicyBundle
        {
            Version = version ?? "dev-" + digest["sha256:".Length..][..12],
            Digest = digest,
            CreatedAt = createdAt ?? DateTimeOffset.UtcNow,
            Source = source,
            Schema = schema,
            Policies = policies
        };
    }

    public byte[] ToBytes() => JsonSerializer.SerializeToUtf8Bytes(this, Json);

    /// <summary>Parses a bundle and checks its digest matches its content.</summary>
    public static PolicyBundle Parse(ReadOnlySpan<byte> bytes)
    {
        var bundle = JsonSerializer.Deserialize<PolicyBundle>(bytes, Json) ?? throw new InvalidDataException("Empty bundle.");
        if (bundle.Format != FormatName) throw new InvalidDataException($"Unknown bundle format '{bundle.Format}'.");
        var policies = new SortedDictionary<string, string>(bundle.Policies, StringComparer.Ordinal);
        if (ComputeDigest(bundle.Schema, policies) != bundle.Digest)
            throw new InvalidDataException("Bundle digest does not match its content.");
        return bundle with { Policies = policies };
    }
}

/// <summary>
/// Signs and verifies bundle files: ECDSA P-256 over SHA-256 of the file bytes, DER-encoded and base64, the format
/// <c>cosign sign-blob --key</c> writes, so <c>cosign verify-blob --key</c> checks these signatures too.
/// </summary>
public static class BundleSignature
{
    public static string Sign(ReadOnlySpan<byte> blob, string privateKeyPem)
    {
        using var key = ECDsa.Create();
        key.ImportFromPem(privateKeyPem);
        RequireP256(key);
        return Convert.ToBase64String(key.SignData(blob, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
    }

    public static bool Verify(ReadOnlySpan<byte> blob, string signature, string publicKeyPem)
    {
        using var key = ECDsa.Create();
        key.ImportFromPem(publicKeyPem);
        RequireP256(key);
        byte[] sig;
        try { sig = Convert.FromBase64String(signature.Trim()); }
        catch (FormatException) { return false; }
        return key.VerifyData(blob, sig, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
    }

    /// <summary>A new key pair as PEM (PKCS#8 private key, SubjectPublicKeyInfo public key).</summary>
    public static (string PrivateKeyPem, string PublicKeyPem) NewKeyPair()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return (key.ExportPkcs8PrivateKeyPem(), key.ExportSubjectPublicKeyInfoPem());
    }

    private static void RequireP256(ECDsa key)
    {
        if (key.KeySize != 256) throw new CryptographicException("Bundle keys must be ECDSA P-256.");
    }
}
