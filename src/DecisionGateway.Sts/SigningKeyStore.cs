using System.Globalization;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace DecisionGateway.Sts;

/// <summary>
/// RSA signing keys kept as PEM files so tokens survive restarts. The JWKS publishes the newest three, so tokens signed
/// just before a rotation still validate. Replicas share the folder: one at a time makes a key, each reads the folder
/// again every <see cref="StsOptions.KeyRefreshSeconds"/>, and a new key signs only after
/// <see cref="StsOptions.KeyActivationMinutes"/>, when every replica publishes it.
/// Phase 2+: move keys to Azure Key Vault / an HSM and sign remotely.
/// </summary>
public sealed class SigningKeyStore
{
    private const int PublishedKeys = 3;
    private const string Stamp = "yyyyMMddHHmmss";
    private static readonly TimeSpan LockWait = TimeSpan.FromSeconds(10);

    private sealed record KeyFile(string Kid, string Path, DateTimeOffset Created);
    private sealed record Loaded(IReadOnlyList<RsaSecurityKey> All, RsaSecurityKey Current);   // All: newest first

    private readonly StsOptions _options;
    private readonly TimeProvider _clock;
    private readonly ILogger _logger;
    private readonly Lock _refreshing = new();
    private volatile Loaded _keys;

    public SigningKeyStore(IOptions<StsOptions> options, ILogger<SigningKeyStore>? logger = null, TimeProvider? clock = null)
    {
        _logger = logger ?? NullLogger<SigningKeyStore>.Instance;
        _options = options.Value;
        _clock = clock ?? TimeProvider.System;
        if (string.IsNullOrWhiteSpace(_options.KeysPath))
        {
            var key = NewKey(_clock.GetUtcNow());
            _keys = new([key], key);
            _logger.LogWarning("Sts:KeysPath is not set; using an ephemeral signing key (tokens die with the process).");
            return;
        }
        Directory.CreateDirectory(_options.KeysPath);
        _keys = Load(null);
        _logger.LogInformation("Signing with key {Kid}; publishing {Count} key(s)", _keys.Current.KeyId, _keys.All.Count);
    }

    public RsaSecurityKey Current => _keys.Current;
    public IReadOnlyList<RsaSecurityKey> All => _keys.All;

    /// <summary>Reads the folder again: keys other replicas made or an operator deleted, a rotation that is due.</summary>
    public void Refresh()
    {
        if (string.IsNullOrWhiteSpace(_options.KeysPath)) return;
        lock (_refreshing)
        {
            var before = _keys;
            _keys = Load(before);
            if (_keys.Current.KeyId != before.Current.KeyId || _keys.All.Count != before.All.Count)
                _logger.LogInformation("Signing with key {Kid}; publishing {Count} key(s)", _keys.Current.KeyId, _keys.All.Count);
        }
    }

    private Loaded Load(Loaded? before)
    {
        var files = Files();
        if (Due(files))
        {
            using var exclusive = Lock();
            files = Files();   // another replica may have made it meanwhile
            if (Due(files))
            {
                Create();
                files = Files();
            }
        }

        var published = files.Take(PublishedKeys).ToList();
        var keys = published.Select(f => before?.All.FirstOrDefault(k => k.KeyId == f.Kid) ?? Read(f)).ToList();
        // The newest key every replica has had time to publish. When none is old enough (first start), the oldest: a
        // replica that makes one more doesn't change which key signs.
        var ready = published.FindIndex(f => _clock.GetUtcNow() - f.Created >= TimeSpan.FromMinutes(_options.KeyActivationMinutes));
        return new(keys, keys[ready >= 0 ? ready : ^1]);
    }

    private bool Due(List<KeyFile> files) =>
        files.Count == 0 || _clock.GetUtcNow() - files[0].Created > TimeSpan.FromDays(_options.KeyRotationDays);

    /// <summary>Newest first. When a key was made is part of its name; keys from before that go by the file's time.</summary>
    private List<KeyFile> Files() => new DirectoryInfo(_options.KeysPath!).GetFiles("key-*.pem")
        .Select(f =>
        {
            var kid = Path.GetFileNameWithoutExtension(f.Name)["key-".Length..];
            var made = kid.IndexOf('-') == Stamp.Length && DateTimeOffset.TryParseExact(kid[..Stamp.Length], Stamp, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal, out var t) ? t : new DateTimeOffset(f.CreationTimeUtc, TimeSpan.Zero);
            return new KeyFile(kid, f.FullName, made);
        })
        .OrderByDescending(f => f.Created).ThenByDescending(f => f.Kid, StringComparer.Ordinal).ToList();

    private void Create()
    {
        var key = NewKey(_clock.GetUtcNow());
        var path = Path.Combine(_options.KeysPath!, $"key-{key.KeyId}.pem");
        // Under another name first: a replica never reads half a key.
        var partial = path + ".tmp";
        File.WriteAllText(partial, "");
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(partial, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        File.WriteAllText(partial, key.Rsa.ExportPkcs8PrivateKeyPem());
        File.Move(partial, path);
        _logger.LogInformation("Created signing key {Kid}", key.KeyId);
    }

    private static RsaSecurityKey Read(KeyFile file)
    {
        var rsa = RSA.Create();
        rsa.ImportFromPem(File.ReadAllText(file.Path));
        return new RsaSecurityKey(rsa) { KeyId = file.Kid };
    }

    /// <summary>One replica at a time: the operating system frees the lock when its holder dies.</summary>
    private FileStream Lock()
    {
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        while (true)
        {
            try { return new FileStream(Path.Combine(_options.KeysPath!, "keys.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
            catch (IOException) when (System.Diagnostics.Stopwatch.GetElapsedTime(started) < LockWait) { Thread.Sleep(50); }
        }
    }

    public object Jwks() => new
    {
        keys = _keys.All.Select(k =>
        {
            var p = k.Rsa.ExportParameters(false);
            return new { kty = "RSA", use = "sig", alg = "RS256", kid = k.KeyId,
                         n = Base64UrlEncoder.Encode(p.Modulus), e = Base64UrlEncoder.Encode(p.Exponent) };
        })
    };

    private static RsaSecurityKey NewKey(DateTimeOffset now) => new(RSA.Create(2048))
    {
        KeyId = now.UtcDateTime.ToString(Stamp, CultureInfo.InvariantCulture) + "-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8))
    };
}

/// <summary>Keeps a running STS on the keys in the folder (<see cref="SigningKeyStore.Refresh"/>).</summary>
public sealed class SigningKeyRefresh(SigningKeyStore keys, IOptions<StsOptions> options, ILogger<SigningKeyRefresh> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(Math.Max(1, options.Value.KeyRefreshSeconds)));
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                try { keys.Refresh(); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or ArgumentException)
                {
                    logger.LogError(ex, "Can't read the signing keys; carrying on with the ones loaded");
                }
            }
        }
        catch (OperationCanceledException) { }
    }
}
