using System.Text.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.Decision.Api;
using DecisionGateway.Decision.Fga;
using DecisionGateway.Sts;
using Microsoft.Extensions.Caching.Hybrid;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using OpenFga.Sdk.Client.Model;

namespace DecisionGateway.Decision.Engine.Tests;

public sealed class CachingTests
{
    [Fact]
    public async Task Cacheable_checks_are_served_from_cache_and_others_always_go_to_fga()
    {
        var services = new ServiceCollection();
        services.AddHybridCache();
        var cache = services.BuildServiceProvider().GetRequiredService<HybridCache>();

        var fake = new FakeFga();
        var state = new FgaState();
        state.Set("store1", "model1");
        var caching = new CachingFgaAuthorizer(fake, cache, state, Options.Create(new OpenFgaOptions { CacheSeconds = 60 }));

        FgaCheck[] checks =
        [
            new("agent:report-bot", "allowed_agent", "tool:invoices.get", Cacheable: true),
            new("user:alice", "delegator", "agent:x", new Dictionary<string, object> { ["current_time"] = "2026-01-01T00:00:00Z" })
        ];

        var first = await caching.CheckAsync(checks, FgaConsistency.MinimizeLatency, TestContext.Current.CancellationToken);
        var second = await caching.CheckAsync(checks, FgaConsistency.MinimizeLatency, TestContext.Current.CancellationToken);

        Assert.All(first, r => Assert.False(r.FromCache));
        Assert.True(second[0].FromCache);
        Assert.False(second[1].FromCache);
        Assert.Equal(3, fake.Received.Count); // 2 on the first call, only the uncacheable one on the second

        // Higher consistency (tier 2+) bypasses the cache entirely.
        var strict = await caching.CheckAsync(checks, FgaConsistency.HigherConsistency, TestContext.Current.CancellationToken);
        Assert.All(strict, r => Assert.False(r.FromCache));
    }
}

/// <summary>An FGA stand-in that answers "deny" and, while it does, runs <see cref="During"/> (a grant written, the cache flushed).</summary>
public sealed class FlushingFga : IFgaAuthorizer
{
    public Func<Task>? During { get; set; }
    public int Calls { get; private set; }

    public async Task<IReadOnlyList<FgaCheckResult>> CheckAsync(IReadOnlyList<FgaCheck> checks, FgaConsistency consistency, CancellationToken ct = default)
    {
        Calls++;
        if (During is { } during) { During = null; await during(); }
        return checks.Select(c => new FgaCheckResult(c, false)).ToList();
    }
}

/// <summary>P3.9: one OpenFGA store per tenant.</summary>
public sealed class FgaTenantTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly FgaCheck[] Grant = [new("agent:report-bot", "allowed_agent", "tool:ledger.read", Cacheable: true)];

    /// <summary>Allows the check in one tenant only; counts calls per tenant.</summary>
    private sealed class TenantFga(string tenant, Dictionary<string, int> calls, string allowedIn) : IFgaAuthorizer
    {
        public IFgaAuthorizer ForTenant(string other) => new TenantFga(other, calls, allowedIn);

        public Task<IReadOnlyList<FgaCheckResult>> CheckAsync(IReadOnlyList<FgaCheck> checks, FgaConsistency consistency, CancellationToken ct = default)
        {
            calls[tenant] = calls.GetValueOrDefault(tenant) + 1;
            return Task.FromResult<IReadOnlyList<FgaCheckResult>>(checks.Select(c => new FgaCheckResult(c, tenant == allowedIn)).ToList());
        }
    }

    [Fact]
    public async Task Cached_answers_never_cross_tenants()
    {
        var services = new ServiceCollection();
        services.AddHybridCache();
        var cache = services.BuildServiceProvider().GetRequiredService<HybridCache>();
        var state = new FgaState();
        state.Set("contoso", "store-c", "model1");
        state.Set("fabrikam", "store-f", "model1");
        var calls = new Dictionary<string, int>();
        var caching = new CachingFgaAuthorizer(new TenantFga("contoso", calls, allowedIn: "fabrikam"), cache, state,
            Options.Create(new OpenFgaOptions { CacheSeconds = 60 }), null, new FgaCacheInvalidator(cache));

        Assert.False((await caching.CheckAsync(Grant, FgaConsistency.MinimizeLatency, Ct))[0].Allowed);           // contoso: cached "no"
        Assert.True((await caching.ForTenant("fabrikam").CheckAsync(Grant, FgaConsistency.MinimizeLatency, Ct))[0].Allowed);
        Assert.True((await caching.ForTenant("fabrikam").CheckAsync(Grant, FgaConsistency.MinimizeLatency, Ct))[0].FromCache);
        Assert.False((await caching.CheckAsync(Grant, FgaConsistency.MinimizeLatency, Ct))[0].Allowed);
        Assert.Equal(1, calls["contoso"]);
        Assert.Equal(1, calls["fabrikam"]);
    }

    [Fact]
    public async Task A_tenant_without_a_store_is_denied_without_asking_openfga()
    {
        var state = new FgaState();
        state.Set("store-c", "model1");   // the default tenant only
        var fga = new OpenFgaAuthorizer(new OpenFga.Sdk.Client.OpenFgaClient(new OpenFga.Sdk.Client.ClientConfiguration { ApiUrl = "http://127.0.0.1:9" }),
            state, Microsoft.Extensions.Logging.Abstractions.NullLogger<OpenFgaAuthorizer>.Instance);

        var r = await fga.ForTenant("northwind").CheckAsync(Grant, FgaConsistency.MinimizeLatency, Ct);
        Assert.False(r[0].Allowed);
        Assert.Contains("northwind", r[0].Error);
    }

    [Fact]
    public void Each_tenant_has_its_own_store_settings()
    {
        var o = new OpenFgaOptions
        {
            Tenants = { ["fabrikam"] = new OpenFgaTenantOptions { TuplesPath = "policies/fga/tuples.fabrikam.json" } }
        };
        Assert.Equal(["contoso", "fabrikam"], o.AllTenants);
        Assert.Equal(("decision-gateway", "policies/fga/tuples.json"), (o.For("contoso").StoreName, o.For("contoso").TuplesPath));
        Assert.Equal(("decision-gateway-fabrikam", "policies/fga/tuples.fabrikam.json"), (o.For("fabrikam").StoreName, o.For("fabrikam").TuplesPath));
        Assert.Throws<InvalidOperationException>(() => o.For("northwind"));
    }
}

public sealed class CacheFlushRaceTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly FgaCheck[] Grant = [new("agent:report-bot", "allowed_agent", "tool:analytics.query", Cacheable: true)];

    private static (CachingFgaAuthorizer Caching, FgaCacheInvalidator Invalidator, FlushingFga Fga) Build()
    {
        var services = new ServiceCollection();
        services.AddHybridCache();
        var cache = services.BuildServiceProvider().GetRequiredService<HybridCache>();
        var state = new FgaState();
        state.Set("store1", "model1");
        var fga = new FlushingFga();
        var invalidator = new FgaCacheInvalidator(cache);
        return (new CachingFgaAuthorizer(fga, cache, state, Options.Create(new OpenFgaOptions { CacheSeconds = 60 }), null, invalidator), invalidator, fga);
    }

    [Fact]
    public async Task An_answer_fetched_while_the_cache_was_flushed_is_not_stored()
    {
        // The grant is approved while this check is at OpenFGA: its "deny" predates the grant and must not outlive the flush.
        var (caching, invalidator, fga) = Build();
        fga.During = () => invalidator.FlushAsync(Ct);

        Assert.False((await caching.CheckAsync(Grant, FgaConsistency.MinimizeLatency, Ct))[0].Allowed);
        var next = await caching.CheckAsync(Grant, FgaConsistency.MinimizeLatency, Ct);

        Assert.False(next[0].FromCache);
        Assert.Equal(2, fga.Calls);
    }

    [Fact]
    public async Task Answers_are_cached_when_nothing_was_flushed_meanwhile()
    {
        var (caching, _, fga) = Build();
        await caching.CheckAsync(Grant, FgaConsistency.MinimizeLatency, Ct);
        Assert.True((await caching.CheckAsync(Grant, FgaConsistency.MinimizeLatency, Ct))[0].FromCache);
        Assert.Equal(1, fga.Calls);
    }

    /// <summary>A shared second-level cache (Redis in the HA stack) that records what reaches it.</summary>
    private sealed class RecordingL2 : Microsoft.Extensions.Caching.Distributed.IDistributedCache
    {
        public List<string> Touched { get; } = [];
        public byte[]? Get(string key) { Touched.Add(key); return null; }
        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) { Touched.Add(key); return Task.FromResult<byte[]?>(null); }
        public void Set(string key, byte[] value, Microsoft.Extensions.Caching.Distributed.DistributedCacheEntryOptions options) => Touched.Add(key);
        public Task SetAsync(string key, byte[] value, Microsoft.Extensions.Caching.Distributed.DistributedCacheEntryOptions options, CancellationToken token = default) { Touched.Add(key); return Task.CompletedTask; }
        public void Refresh(string key) { }
        public Task RefreshAsync(string key, CancellationToken token = default) => Task.CompletedTask;
        public void Remove(string key) { }
        public Task RemoveAsync(string key, CancellationToken token = default) => Task.CompletedTask;
    }

    [Fact]
    public async Task Answers_stay_in_this_replica_and_never_reach_the_shared_cache()
    {
        // Another replica's answer may predate a grant change this replica has already caught up with.
        var l2 = new RecordingL2();
        var services = new ServiceCollection();
        services.AddSingleton<Microsoft.Extensions.Caching.Distributed.IDistributedCache>(l2);
        services.AddHybridCache();
        var cache = services.BuildServiceProvider().GetRequiredService<HybridCache>();
        var state = new FgaState();
        state.Set("store1", "model1");
        var fga = new FlushingFga();
        var caching = new CachingFgaAuthorizer(fga, cache, state, Options.Create(new OpenFgaOptions { CacheSeconds = 60 }), null, new FgaCacheInvalidator(cache));

        await caching.CheckAsync(Grant, FgaConsistency.MinimizeLatency, Ct);
        Assert.True((await caching.CheckAsync(Grant, FgaConsistency.MinimizeLatency, Ct))[0].FromCache);

        Assert.DoesNotContain(l2.Touched, k => k.Contains("analytics.query"));
    }

    [Fact]
    public async Task A_flush_drops_what_was_cached()
    {
        var (caching, invalidator, fga) = Build();
        await caching.CheckAsync(Grant, FgaConsistency.MinimizeLatency, Ct);
        await invalidator.FlushAsync(Ct);
        Assert.False((await caching.CheckAsync(Grant, FgaConsistency.MinimizeLatency, Ct))[0].FromCache);
        Assert.Equal(2, fga.Calls);
    }
}

public sealed class ModelAndPrincipalTests
{
    [Fact]
    public void Fga_model_json_deserializes_into_the_sdk_request()
    {
        var json = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "policies", "fga", "model.json"));
        var model = JsonSerializer.Deserialize<ClientWriteAuthorizationModelRequest>(json)!;
        Assert.Equal("1.1", model.SchemaVersion);
        Assert.Contains(model.TypeDefinitions, t => t.Type == "invoice");
        Assert.True(model.Conditions!.ContainsKey("amount_within_limit"));
    }

    [Fact]
    public void Nested_act_claim_becomes_actor_chain_current_actor_first()
    {
        var chain = PrincipalFactory.ParseActorChain("""{"sub":"agent:b","act":{"sub":"agent:a"}}""");
        Assert.Equal(["agent:b", "agent:a"], chain);
    }
}

public sealed class TokenServiceTests
{
    internal static StsOptions Options_(string? keysPath = null) => new()
    {
        KeysPath = keysPath,
        Users = [new StsUser { Username = "alice", Groups = ["finance"], Scopes = ["invoices.read", "payments.pay", "kb.search"] }],
        Clients =
        [
            new StsClient { ClientId = "invoice-assistant", ClientSecret = "s1", GrantTypes = ["token-exchange"], Scopes = ["invoices.read", "payments.pay", "email.send"] },
            new StsClient { ClientId = "support-copilot", ClientSecret = "s2", GrantTypes = ["token-exchange"], Scopes = ["invoices.read", "kb.search"] },
            new StsClient { ClientId = "report-bot", ClientSecret = "s3", GrantTypes = ["client_credentials"], Scopes = ["invoices.read"], Subject = "agent:report-bot" },
            new StsClient { ClientId = "gateway-proxy", ClientSecret = "s4", GrantTypes = ["tool-token"], AllowedAudiences = ["tool:invoices-api"] }
        ]
    };

    internal static TokenService Sts(StsOptions? options = null, ExternalIssuers? external = null)
    {
        var o = Options.Create(options ?? Options_());
        return new TokenService(o, new SigningKeyStore(o), TimeProvider.System, external);
    }

    private static StsOptions TwoTenants()
    {
        var o = Options_();
        o.Users.Add(new StsUser { Username = "erin", Tenant = "fabrikam", Scopes = ["invoices.read"] });
        // fabrikam's own report-bot: the same agent name as contoso's, a different client id.
        o.Clients.Add(new StsClient { ClientId = "fabrikam.report-bot", ClientSecret = "f1", GrantTypes = ["client_credentials", "token-exchange"],
                                      Scopes = ["invoices.read"], Subject = "agent:report-bot", Tenant = "fabrikam" });
        return o;
    }

    [Fact]
    public void Tokens_carry_the_tenant_of_the_client_or_user()
    {
        var sts = Sts(TwoTenants());
        var fab = new JsonWebToken(sts.ClientCredentials(sts.AuthenticateClient("fabrikam.report-bot", "f1"), null).AccessToken);
        var con = new JsonWebToken(sts.ClientCredentials(sts.AuthenticateClient("report-bot", "s3"), null).AccessToken);

        Assert.Equal(("agent:report-bot", "fabrikam"), (fab.Subject, fab.GetPayloadValue<string>("tid")));
        Assert.Equal(("agent:report-bot", "contoso"), (con.Subject, con.GetPayloadValue<string>("tid")));
        Assert.Equal("fabrikam", new JsonWebToken(sts.DevLogin("erin").AccessToken).GetPayloadValue<string>("tid"));
    }

    [Fact]
    public async Task An_agent_cannot_act_for_a_user_of_another_tenant()
    {
        var sts = Sts(TwoTenants());
        var cross = await Assert.ThrowsAsync<TokenError>(() => sts.ExchangeAsync(sts.AuthenticateClient("invoice-assistant", "s1"),
            sts.DevLogin("erin").AccessToken, TokenService.AccessTokenType, null, null));
        Assert.Equal("invalid_grant", cross.Error);

        var own = await sts.ExchangeAsync(sts.AuthenticateClient("fabrikam.report-bot", "f1"), sts.DevLogin("erin").AccessToken,
            TokenService.AccessTokenType, null, null);
        var jwt = new JsonWebToken(own.AccessToken);
        Assert.Equal("fabrikam", jwt.GetPayloadValue<string>("tid"));
        Assert.Contains("agent:report-bot", jwt.GetPayloadValue<System.Text.Json.JsonElement>("act").GetRawText()); // the agent's name, not its client id
    }

    [Fact]
    public async Task Token_exchange_adds_actor_and_narrows_scopes()
    {
        var sts = Sts();
        var user = sts.DevLogin("alice");
        var agent = sts.AuthenticateClient("invoice-assistant", "s1");

        var delegated = await sts.ExchangeAsync(agent, user.AccessToken, TokenService.AccessTokenType, null, "task_1");
        var jwt = new JsonWebToken(delegated.AccessToken);

        Assert.Equal("user:alice", jwt.Subject);
        Assert.Equal("decision-gateway", jwt.Audiences.Single());
        Assert.Equal("invoices.read payments.pay", delegated.Scope); // email.send: agent has it, user does not
        Assert.Equal("agent:invoice-assistant", jwt.GetPayloadValue<JsonElement>("act").GetProperty("sub").GetString());
        Assert.Equal("task_1", jwt.GetPayloadValue<string>("task_id"));
    }

    [Fact]
    public async Task Agent_to_agent_exchange_nests_the_chain_and_only_narrows()
    {
        var sts = Sts();
        var user = sts.DevLogin("alice");
        var first = await sts.ExchangeAsync(sts.AuthenticateClient("invoice-assistant", "s1"), user.AccessToken, TokenService.AccessTokenType, null, null);
        var second = await sts.ExchangeAsync(sts.AuthenticateClient("support-copilot", "s2"), first.AccessToken, TokenService.AccessTokenType, null, null);

        var act = new JsonWebToken(second.AccessToken).GetPayloadValue<JsonElement>("act").GetRawText();
        Assert.Equal(["agent:support-copilot", "agent:invoice-assistant"], PrincipalFactory.ParseActorChain(act));
        Assert.Equal("invoices.read", second.Scope);
    }

    /// <summary>P3.10: an agent exchanging its own token again and again can't push the agent before it out of the chain.</summary>
    [Fact]
    public async Task A_chain_grows_no_longer_than_the_decision_service_reads()
    {
        var sts = Sts();
        var token = (await sts.ExchangeAsync(sts.AuthenticateClient("support-copilot", "s2"), sts.DevLogin("alice").AccessToken, TokenService.AccessTokenType, null, null)).AccessToken;
        var invoice = sts.AuthenticateClient("invoice-assistant", "s1");
        for (var i = 1; i < GatewayPrincipal.MaxActors; i++)
            token = (await sts.ExchangeAsync(invoice, token, TokenService.AccessTokenType, null, null)).AccessToken;

        var chain = PrincipalFactory.ParseActorChain(new JsonWebToken(token).GetPayloadValue<JsonElement>("act").GetRawText());
        Assert.Equal((GatewayPrincipal.MaxActors, "agent:support-copilot"), (chain.Count, chain[^1]));
        var ex = await Assert.ThrowsAsync<TokenError>(() => sts.ExchangeAsync(invoice, token, TokenService.AccessTokenType, null, null));
        Assert.Equal("invalid_grant", ex.Error);
    }

    [Fact]
    public void Wrong_secret_and_wrong_grant_are_rejected()
    {
        var sts = Sts();
        Assert.Equal("invalid_client", Assert.Throws<TokenError>(() => sts.AuthenticateClient("report-bot", "nope")).Error);
        Assert.Equal("unauthorized_client", Assert.Throws<TokenError>(() => sts.ClientCredentials(sts.AuthenticateClient("invoice-assistant", "s1"), null)).Error);
    }

    [Fact]
    public async Task Tokens_from_another_issuer_key_are_rejected()
    {
        var foreign = Sts().DevLogin("alice"); // different process-local signing key
        var ex = await Assert.ThrowsAsync<TokenError>(() =>
            Sts().ExchangeAsync(Sts().AuthenticateClient("invoice-assistant", "s1"), foreign.AccessToken, TokenService.AccessTokenType, null, null));
        Assert.Equal("invalid_grant", ex.Error);
    }
}
