using System.Security.Cryptography;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Policy;

/// <summary>Where the decision service gets its policy bundle (<c>Gateway:Policy</c>).</summary>
public sealed class PolicyOptions
{
    public const string Section = "Gateway:Policy";

    /// <summary>Adds the Policy stage. Off: no contextual policy (the Principal stage keeps its built-in irreversible-tool rule).</summary>
    public bool Enabled { get; set; }

    /// <summary>A signed bundle file (<c>bundle.json</c>, signature in <c>bundle.json.sig</c>). Watched for changes.</summary>
    public string? Bundle { get; set; }

    /// <summary>Development only: build the bundle from this directory's <c>.cedar</c> files (unsigned). Needs <see cref="RequireSignature"/> off.</summary>
    public string? Directory { get; set; }

    /// <summary>PEM public key (ECDSA P-256) that bundles must be signed with, or a path to one in <see cref="PublicKeyPath"/>.</summary>
    public string? PublicKey { get; set; }
    public string? PublicKeyPath { get; set; }

    public bool RequireSignature { get; set; } = true;

    /// <summary>How often to check the bundle file for a new version.</summary>
    public int PollSeconds { get; set; } = 5;
}

public enum PolicyChangeKind { Loaded, Reloaded, RolledBack }

/// <summary>A bundle became active. <paramref name="Previous"/> is null for the first load.</summary>
public sealed record PolicyChange(PolicyChangeKind Kind, PolicyBundleInfo Active, PolicyBundleInfo? Previous, string? Actor, string? Reason);

public sealed record PolicyBundleInfo(string Version, string Digest, DateTimeOffset CreatedAt, string? Source, bool Signed,
    string Origin, DateTimeOffset LoadedAt, IReadOnlyList<PolicyRule> Policies);

public sealed record PolicyStatus(PolicyBundleInfo? Active, PolicyBundleInfo? Previous, string? LastError, DateTimeOffset? LastErrorAt,
    bool RequireSignature);

public sealed record PolicyLoadOutcome(bool Ok, bool Changed, string? Error, PolicyBundleInfo? Active)
{
    public static PolicyLoadOutcome Unchanged(PolicyBundleInfo? active) => new(true, false, null, active);
}

/// <summary>
/// The active policy bundle, and the one before it for instant rollback. Bundles are verified (signature, digest,
/// Cedar validation against the schema) before they become active; a bundle that fails leaves the active one in place.
/// </summary>
public sealed class PolicyStore : IPolicyEngine, IDisposable
{
    private sealed record Loaded(CedarPolicySet Set, PolicyBundleInfo Info);

    private readonly PolicyOptions _options;
    private readonly ILogger<PolicyStore> _logger;
    private readonly TimeProvider _clock;
    private readonly CedarWasm _runtime;
    private readonly bool _ownsRuntime;
    private readonly Lock _gate = new();
    private readonly string? _publicKey;
    private volatile Loaded? _active;
    private Loaded? _previous;
    private string? _lastFileHash;
    private string? _lastError;
    private DateTimeOffset? _lastErrorAt;

    public PolicyStore(IOptions<PolicyOptions> options, ILogger<PolicyStore> logger, TimeProvider? clock = null, CedarWasm? runtime = null)
    {
        _options = options.Value;
        _logger = logger;
        _clock = clock ?? TimeProvider.System;
        _ownsRuntime = runtime is null;
        _runtime = runtime ?? new CedarWasm();
        _publicKey = _options.PublicKey ?? (_options.PublicKeyPath is { } p ? File.ReadAllText(p) : null);
        if (_options.RequireSignature && _publicKey is null)
            throw new InvalidOperationException("Gateway:Policy:RequireSignature is on but no PublicKey or PublicKeyPath is set.");
        if (_options.Directory is not null && _options.RequireSignature)
            throw new InvalidOperationException("Gateway:Policy:Directory loads unsigned sources; set RequireSignature to false (development only) or use a signed Bundle.");
    }

    /// <summary>Raised after a bundle becomes active (first load, reload or rollback).</summary>
    public event Action<PolicyChange>? Changed;

    public string? ActiveVersion => _active?.Info.Version;

    public PolicyResult Evaluate(PolicyRequest request)
    {
        var active = _active ?? throw new InvalidOperationException("No policy bundle is loaded.");
        return active.Set.Evaluate(request);
    }

    public PolicyStatus Status()
    {
        lock (_gate) return new PolicyStatus(_active?.Info, _previous?.Info, _lastError, _lastErrorAt, _options.RequireSignature);
    }

    /// <summary>Loads the configured bundle or directory. Without <paramref name="force"/>, does nothing if the file has not changed.</summary>
    public PolicyLoadOutcome ReloadFromSource(bool force = false, string? actor = null)
    {
        try
        {
            if (_options.Bundle is { } path)
            {
                var bytes = File.ReadAllBytes(path);
                var sigPath = path + ".sig";
                var sig = File.Exists(sigPath) ? File.ReadAllText(sigPath) : null;
                var hash = Convert.ToHexStringLower(SHA256.HashData([.. bytes, .. System.Text.Encoding.UTF8.GetBytes(sig ?? "")]));
                lock (_gate)
                {
                    if (!force && hash == _lastFileHash) return PolicyLoadOutcome.Unchanged(_active?.Info);
                    _lastFileHash = hash;
                }
                return Activate(bytes, sig, path, actor, reason: null);
            }
            if (_options.Directory is { } dir)
            {
                var bundle = PolicyBundle.FromDirectory(dir);
                lock (_gate)
                {
                    if (!force && bundle.Digest == _lastFileHash) return PolicyLoadOutcome.Unchanged(_active?.Info);
                    _lastFileHash = bundle.Digest;
                }
                return Activate(bundle, signed: false, origin: dir, actor, reason: null);
            }
            return Fail("Gateway:Policy needs Bundle (a signed bundle file) or Directory (development).");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or System.Text.Json.JsonException)
        {
            return Fail($"Could not read the bundle: {ex.Message}");
        }
    }

    /// <summary>Verifies and activates a bundle file's bytes and signature.</summary>
    public PolicyLoadOutcome Activate(byte[] bundleBytes, string? signature, string origin, string? actor, string? reason)
    {
        var signed = false;
        if (signature is not null && _publicKey is not null)
        {
            if (!BundleSignature.Verify(bundleBytes, signature, _publicKey))
                return Fail($"Signature check failed for {origin}; the active bundle stays.");
            signed = true;
        }
        else if (_options.RequireSignature)
        {
            return Fail($"{origin} is not signed; the active bundle stays.");
        }

        PolicyBundle bundle;
        try { bundle = PolicyBundle.Parse(bundleBytes); }
        catch (Exception ex) when (ex is InvalidDataException or System.Text.Json.JsonException)
        {
            return Fail($"{origin}: {ex.Message}");
        }
        return Activate(bundle, signed, origin, actor, reason);
    }

    /// <summary>Activates an already-parsed bundle (tests and the development directory source).</summary>
    public PolicyLoadOutcome Activate(PolicyBundle bundle, bool signed, string origin, string? actor = null, string? reason = null)
    {
        if (_options.RequireSignature && !signed) return Fail($"{origin} is not signed; the active bundle stays.");
        if (_active?.Info.Digest == bundle.Digest && _active.Info.Version == bundle.Version)
            return PolicyLoadOutcome.Unchanged(_active.Info);

        var (set, result) = _runtime.Load(bundle);
        if (set is null) return Fail($"Bundle {bundle.Version} is not valid: {string.Join("; ", result.Errors)}");

        var info = new PolicyBundleInfo(bundle.Version, bundle.Digest, bundle.CreatedAt, bundle.Source, signed, origin,
            _clock.GetUtcNow(), [.. set.Rules.OrderBy(r => r.Id, StringComparer.Ordinal)]);
        PolicyChange change;
        lock (_gate)
        {
            var old = _previous;
            _previous = _active;
            _active = new Loaded(set, info);
            _lastError = null;
            _lastErrorAt = null;
            change = new PolicyChange(_previous is null ? PolicyChangeKind.Loaded : PolicyChangeKind.Reloaded, info, _previous?.Info, actor, reason);
            Retire(old);
        }
        _logger.LogInformation("Policy bundle {Version} ({Digest}) active from {Origin}; {Count} policies", info.Version, info.Digest, origin, info.Policies.Count);
        Changed?.Invoke(change);
        return new PolicyLoadOutcome(true, true, null, info);
    }

    /// <summary>Swaps the active bundle with the previous one. The bundle file is left alone, so polling does not undo it.</summary>
    public PolicyLoadOutcome Rollback(string? actor, string? reason)
    {
        PolicyChange change;
        lock (_gate)
        {
            if (_previous is null || _active is null) return new PolicyLoadOutcome(false, false, "There is no previous bundle to roll back to.", _active?.Info);
            (_active, _previous) = (_previous with { Info = _previous.Info with { LoadedAt = _clock.GetUtcNow() } }, _active);
            change = new PolicyChange(PolicyChangeKind.RolledBack, _active.Info, _previous.Info, actor, reason);
        }
        _logger.LogWarning("Policy bundle rolled back to {Version} by {Actor}: {Reason}", change.Active.Version, actor, reason);
        Changed?.Invoke(change);
        return new PolicyLoadOutcome(true, true, null, change.Active);
    }

    private PolicyLoadOutcome Fail(string error)
    {
        lock (_gate)
        {
            _lastError = error;
            _lastErrorAt = _clock.GetUtcNow();
        }
        _logger.LogError("Policy bundle not loaded: {Error}", error);
        return new PolicyLoadOutcome(false, false, error, _active?.Info);
    }

    // A replaced set may still be serving calls that started before the swap: dispose it a little later.
    private static void Retire(Loaded? old)
    {
        if (old is null) return;
        _ = Task.Delay(TimeSpan.FromSeconds(30)).ContinueWith(_ => old.Set.Dispose(), TaskScheduler.Default);
    }

    public void Dispose()
    {
        _active?.Set.Dispose();
        _previous?.Set.Dispose();
        if (_ownsRuntime) _runtime.Dispose();
    }
}

/// <summary>Loads the bundle before the service takes traffic, then checks for a new one every few seconds.</summary>
public sealed class PolicyReloader(PolicyStore store, IOptions<PolicyOptions> options, ILogger<PolicyReloader> logger) : BackgroundService
{
    public override Task StartAsync(CancellationToken cancellationToken)
    {
        var first = store.ReloadFromSource(force: true);
        if (!first.Ok) logger.LogCritical("No policy bundle loaded at start-up: {Error}. The Policy stage denies every call until one loads.", first.Error);
        return base.StartAsync(cancellationToken);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(Math.Max(1, options.Value.PollSeconds)));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try { store.ReloadFromSource(); }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogError(ex, "Policy bundle check failed");
            }
        }
    }
}

public static class PolicyServiceCollectionExtensions
{
    /// <summary>Registers the Cedar policy store as <see cref="IPolicyEngine"/> and its reloader.</summary>
    public static IServiceCollection AddCedarPolicies(this IServiceCollection services, Action<PolicyOptions> configure)
    {
        services.Configure(configure);
        services.AddSingleton<PolicyStore>();
        services.AddSingleton<IPolicyEngine>(sp => sp.GetRequiredService<PolicyStore>());
        services.AddHostedService<PolicyReloader>();
        return services;
    }
}
