using DecisionGateway.Abstractions;
using DecisionGateway.Registry.Client;
using DecisionGateway.Sts;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>Two token services on one keys folder: each accepts what the other signed, at first start and across a rotation.</summary>
public sealed class SigningKeyTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "dg-keys-" + Guid.NewGuid().ToString("N"));
    private readonly ManualClock _clock = new(new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero));

    public void Dispose() { if (Directory.Exists(_dir)) Directory.Delete(_dir, true); }

    private SigningKeyStore Store() => new(Options.Create(new StsOptions { KeysPath = _dir }), NullLogger<SigningKeyStore>.Instance, _clock);
    private string[] Files() => Directory.GetFiles(_dir, "key-*.pem");
    private static string[] Published(SigningKeyStore s) => s.All.Select(k => k.KeyId).ToArray();

    /// <summary>A token <paramref name="signer"/> signs now is accepted with the keys <paramref name="other"/> publishes now.</summary>
    private static async Task AcceptsAsync(SigningKeyStore signer, SigningKeyStore other)
    {
        var handler = new JsonWebTokenHandler();
        var token = handler.CreateToken(new SecurityTokenDescriptor { Issuer = "i", Audience = "a", Expires = DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = new SigningCredentials(signer.Current, SecurityAlgorithms.RsaSha256) });
        var r = await handler.ValidateTokenAsync(token, new TokenValidationParameters { ValidIssuer = "i", ValidAudience = "a", IssuerSigningKeys = other.All });
        Assert.True(r.IsValid, r.Exception?.Message);
    }

    [Fact]
    public async Task Replicas_that_start_together_make_one_key()
    {
        var stores = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(Store, TestContext.Current.CancellationToken)));
        Assert.Single(Files());
        Assert.Single(stores.Select(s => s.Current.KeyId).Distinct());
        await AcceptsAsync(stores[0], stores[1]);
    }

    [Fact]
    public async Task A_rotation_never_signs_with_a_key_the_other_replica_does_not_publish()
    {
        SigningKeyStore a = Store(), b = Store();
        var old = a.Current.KeyId;

        _clock.Advance(TimeSpan.FromDays(31));
        a.Refresh();                                   // a makes the new key; b hasn't read the folder yet
        Assert.Equal(2, Files().Length);
        Assert.Equal((old, 2), (a.Current.KeyId, a.All.Count));
        await AcceptsAsync(a, b); await AcceptsAsync(b, a);

        _clock.Advance(TimeSpan.FromSeconds(30));
        b.Refresh();                                   // it finds that key and doesn't make another
        Assert.Equal(2, Files().Length);
        Assert.Equal(Published(a), Published(b));

        _clock.Advance(TimeSpan.FromMinutes(10));
        a.Refresh();                                   // now it signs; b still signs with the old one
        Assert.NotEqual(old, a.Current.KeyId);
        await AcceptsAsync(a, b); await AcceptsAsync(b, a);
        b.Refresh();
        Assert.Equal(a.Current.KeyId, b.Current.KeyId);
    }

    [Fact]
    public void A_deleted_key_is_dropped_without_a_restart_and_the_last_one_replaced()
    {
        SigningKeyStore a = Store(), b = Store();
        File.Delete(Files().Single());
        a.Refresh(); b.Refresh();
        Assert.Single(Files());
        Assert.Equal(a.Current.KeyId, b.Current.KeyId);
        Assert.Single(b.All);
    }

    [Fact]
    public void The_newest_key_is_known_by_its_name_also_after_a_restore_gave_every_file_a_new_time()
    {
        var a = Store();
        _clock.Advance(TimeSpan.FromDays(31)); a.Refresh();
        _clock.Advance(TimeSpan.FromMinutes(10)); a.Refresh();
        var files = Files().Order(StringComparer.Ordinal).Select(f => (Path: f, Text: File.ReadAllText(f))).ToList();
        foreach (var f in files) File.Delete(f.Path);
        foreach (var f in files.AsEnumerable().Reverse()) { File.WriteAllText(f.Path, f.Text); Thread.Sleep(20); }   // the old key last
        Assert.Equal(Published(a), Published(Store()));
        Assert.Equal(a.Current.KeyId, Store().Current.KeyId);
    }

    [Fact]
    public void Keys_from_before_and_half_written_ones_are_handled()
    {
        var made = Store().Current;
        // A key named as before this change, and one another replica is still writing.
        File.Move(Files().Single(), Path.Combine(_dir, "key-0123456789abcdef.pem"));
        File.WriteAllText(Path.Combine(_dir, "key-20261201080000-ff.pem.tmp"), "-----BEGIN");
        var s = new SigningKeyStore(Options.Create(new StsOptions { KeysPath = _dir }));
        Assert.Equal(["0123456789abcdef"], Published(s));
        Assert.Equal(made.Rsa.ExportParameters(false).Modulus, s.Current.Rsa.ExportParameters(false).Modulus);
    }

    [Fact]
    public async Task An_sts_without_the_registry_says_so_before_it_uses_up_the_proof()
    {
        var o = Options.Create(TokenServiceTests.Options_());
        var registry = new JsonFileRegistry([], []);
        var sts = new TokenService(o, new SigningKeyStore(o), TimeProvider.System, null, registry, new NotLoaded());
        Assert.Equal("temporarily_unavailable", Assert.Throws<TokenError>(() => sts.RequireRegistry(sts.AuthenticateClient("report-bot", "s3"))).Error);
        sts.RequireRegistry(sts.AuthenticateClient("gateway-proxy", "s4"));   // not an agent: needs no registry
        await sts.CheckAgentAsync(sts.AuthenticateClient("gateway-proxy", "s4"), ct: TestContext.Current.CancellationToken);
    }

    private sealed class NotLoaded : IRegistryChangeFeed
    {
        public bool IsLoaded => false;
        public string Revision => "";
        public event Action<string>? Changed { add { } remove { } }
    }
}
