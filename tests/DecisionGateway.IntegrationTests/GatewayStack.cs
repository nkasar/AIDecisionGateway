extern alias pdp;
extern alias sts;

using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using DecisionGateway.Abstractions;
using DotNet.Testcontainers.Builders;
using DotNet.Testcontainers.Containers;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Testcontainers.Keycloak;

[assembly: AssemblyFixture(typeof(DecisionGateway.IntegrationTests.GatewayStack))]

namespace DecisionGateway.IntegrationTests;

/// <summary>
/// Real Keycloak (with the repo's realm export) and real OpenFGA in containers; the Gateway STS and the
/// decision service in-process. The PDP fetches the STS signing keys through the STS test server, and the
/// STS fetches Keycloak's keys over the network, exactly as in compose. Started once for all tests.
/// </summary>
public sealed class GatewayStack : IAsyncLifetime
{
    // DEVELOPMENT ONLY: throwaway test secrets from src/DecisionGateway.Sts/appsettings.Development.json.
    public static readonly Dictionary<string, string> Secrets = new()
    {
        ["invoice-assistant"] = "dev-only-invoice-assistant-secret",
        ["support-copilot"] = "dev-only-support-copilot-secret",
        ["report-bot"] = "dev-only-report-bot-secret",
        ["gateway-admin"] = "dev-only-gateway-admin-secret"
    };

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    private KeycloakContainer _keycloak = null!;
    private IContainer _openFga = null!;
    private readonly HttpClient _http = new();

    public WebApplicationFactory<sts::Program> Sts { get; private set; } = null!;
    public WebApplicationFactory<pdp::Program> Pdp { get; private set; } = null!;
    public string RealmUrl { get; private set; } = "";
    public string OpenFgaUrl { get; private set; } = "";

    public async ValueTask InitializeAsync()
    {
        var realm = await File.ReadAllBytesAsync(Path.Combine(AppContext.BaseDirectory, "keycloak", "gateway-realm.json"));
        _keycloak = new KeycloakBuilder("quay.io/keycloak/keycloak:26.8.2")
            .WithResourceMapping(realm, FilePath.Of("/opt/keycloak/data/import/gateway-realm.json"))
            .WithCommand("--import-realm")
            .Build();
        _openFga = new ContainerBuilder("openfga/openfga:v1.23.0")
            .WithCommand("run")
            .WithEnvironment("OPENFGA_DATASTORE_ENGINE", "memory")
            .WithEnvironment("OPENFGA_PLAYGROUND_ENABLED", "false")
            .WithPortBinding(8080, true)
            .WithWaitStrategy(Wait.ForUnixContainer().UntilHttpRequestIsSucceeded(r => r.ForPort(8080).ForPath("/healthz")))
            .Build();
        await Task.WhenAll(_keycloak.StartAsync(), _openFga.StartAsync());

        RealmUrl = _keycloak.GetBaseAddress().TrimEnd('/') + "/realms/gateway";
        OpenFgaUrl = $"http://{_openFga.Hostname}:{_openFga.GetMappedPublicPort(8080)}";

        Sts = new WebApplicationFactory<sts::Program>().WithWebHostBuilder(b =>
        {
            b.UseEnvironment("Development");
            b.ConfigureAppConfiguration((_, c) => c.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Sts:KeysPath"] = "",   // ephemeral signing key
                ["Sts:TrustedIssuers:0:Issuer"] = RealmUrl,
                ["Sts:TrustedIssuers:0:JwksUri"] = RealmUrl + "/protocol/openid-connect/certs",
                ["Sts:TrustedIssuers:0:Audience"] = "agent-apps"
            }));
        });
        var stsHandler = Sts.Server.CreateHandler();

        Pdp = new WebApplicationFactory<pdp::Program>().WithWebHostBuilder(b =>
        {
            b.UseEnvironment("Development");
            b.ConfigureAppConfiguration((_, c) => c.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:OpenFga:ApiUrl"] = OpenFgaUrl,
                ["Gateway:Auth:MetadataAddress"] = "http://sts.test/.well-known/openid-configuration",
                ["Gateway:Audit:Provider"] = "InMemory",
                ["Gateway:KillSwitch:Provider"] = "InMemory",
                // Policy (P2.7): the shipped Cedar sources, with every hour counted as business hours so results don't depend on the clock.
                ["Gateway:Policy:BusinessHours:Start"] = "0",
                ["Gateway:Policy:BusinessHours:End"] = "24",
                ["Gateway:Policy:BusinessHours:Days:0"] = "Monday", ["Gateway:Policy:BusinessHours:Days:1"] = "Tuesday",
                ["Gateway:Policy:BusinessHours:Days:2"] = "Wednesday", ["Gateway:Policy:BusinessHours:Days:3"] = "Thursday",
                ["Gateway:Policy:BusinessHours:Days:4"] = "Friday", ["Gateway:Policy:BusinessHours:Days:5"] = "Saturday",
                ["Gateway:Policy:BusinessHours:Days:6"] = "Sunday",
                // People in the admin portal: Keycloak tokens (P2.5).
                ["Gateway:Auth:Users:Issuer"] = RealmUrl,
                ["Gateway:Auth:Users:MetadataAddress"] = RealmUrl + "/.well-known/openid-configuration",
                ["Gateway:Auth:Users:RequireHttpsMetadata"] = "false"
            }));
            // The PDP reaches the in-process STS for its discovery document and signing keys (Keycloak is a real container).
            b.ConfigureTestServices(s => s.ConfigureAll<JwtBearerOptions>(o =>
            {
                if (!o.MetadataAddress.StartsWith(RealmUrl, StringComparison.Ordinal)) o.BackchannelHttpHandler = stsHandler;
            }));
        });
        _ = Pdp.Server;   // start the host: the OpenFGA bootstrapper writes the model, seed tuples and grants

        await WaitForBootstrapAsync();
    }

    /// <summary>The PDP has bootstrapped OpenFGA once report-bot (grant + seed tuple) may read INV-42.</summary>
    private async Task WaitForBootstrapAsync()
    {
        await WaitForKeycloakGroupsAsync();
        var token = await AgentTokenAsync("report-bot");
        var deadline = DateTime.UtcNow.AddSeconds(60);
        DecisionResponse? last = null;
        while (DateTime.UtcNow < deadline)
        {
            last = await DecideAsync(token, "invoices.get", new { invoiceId = "INV-42" });
            if (last.Decision == DecisionOutcome.Permit) return;
            await Task.Delay(500);
        }
        throw new TimeoutException($"OpenFGA bootstrap did not finish: last decision {last?.Decision} {string.Join(", ", last?.Reasons.Select(r => r.Code) ?? [])}");
    }

    /// <summary>
    /// Right after its realm import, Keycloak can issue tokens without the groups claim for a while, which made the first
    /// tests that rely on group membership fail now and then. Wait until alice's token carries her group.
    /// </summary>
    private async Task WaitForKeycloakGroupsAsync()
    {
        var deadline = DateTime.UtcNow.AddSeconds(60);
        string? last = null;
        while (DateTime.UtcNow < deadline)
        {
            var token = await PasswordGrantAsync("alice", "demo-cli", null);
            var payload = token.Split('.')[1].Replace('-', '+').Replace('_', '/');
            last = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(payload.PadRight(payload.Length + (4 - payload.Length % 4) % 4, '=')));
            if (last.Contains("\"groups\"", StringComparison.Ordinal) && last.Contains("finance", StringComparison.Ordinal)) return;
            await Task.Delay(500);
        }
        throw new TimeoutException($"Keycloak tokens never carried groups: {last}");
    }

    // ---- Tokens ----------------------------------------------------------------------------------

    private readonly Dictionary<string, string> _mfaTokens = [];
    private readonly SemaphoreSlim _mfaLock = new(1, 1);

    /// <summary>
    /// DEVELOPMENT ONLY: Keycloak password grant for the throwaway users. With <paramref name="mfa"/>, through 'demo-cli-mfa'
    /// with the user's seeded TOTP code (amr pwd, otp); otherwise 'demo-cli', password only (amr pwd).
    /// Keycloak accepts each TOTP code once, so MFA tokens are reused across tests (they live 10 minutes).
    /// </summary>
    public async Task<string> UserTokenAsync(string user, bool mfa = false)
    {
        if (!mfa) return await PasswordGrantAsync(user, "demo-cli", null);
        await _mfaLock.WaitAsync();
        try
        {
            if (!_mfaTokens.TryGetValue(user, out var token))
                _mfaTokens[user] = token = await PasswordGrantAsync(user, "demo-cli-mfa", DevTotp.Code($"dev-only-totp-{user}-not-a-secret", DateTimeOffset.UtcNow));
            return token;
        }
        finally { _mfaLock.Release(); }
    }

    private async Task<string> PasswordGrantAsync(string user, string client, string? totp)
    {
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "password", ["client_id"] = client, ["username"] = user, ["password"] = $"dev-only-{user}"
        };
        if (totp is not null) form["totp"] = totp;
        using var resp = await _http.PostAsync($"{RealmUrl}/protocol/openid-connect/token", new FormUrlEncodedContent(form));
        if (!resp.IsSuccessStatusCode) throw new HttpRequestException($"Sign-in failed for {user} via {client}: {await resp.Content.ReadAsStringAsync()}");
        return (await resp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("access_token").GetString()!;
    }

    public async Task<string> ExchangeAsync(string userToken, string agent)
    {
        using var sts = Sts.CreateClient();
        using var resp = await sts.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange",
            ["client_id"] = agent, ["client_secret"] = Secrets[agent],
            ["subject_token"] = userToken, ["subject_token_type"] = "urn:ietf:params:oauth:token-type:access_token"
        }));
        if (!resp.IsSuccessStatusCode) throw new HttpRequestException($"Exchange failed: {(int)resp.StatusCode} {await resp.Content.ReadAsStringAsync()}");
        return (await resp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("access_token").GetString()!;
    }

    public async Task<string> DelegatedTokenAsync(string user, string agent, bool mfa = false) => await ExchangeAsync(await UserTokenAsync(user, mfa), agent);

    public async Task<string> AgentTokenAsync(string agent)
    {
        using var sts = Sts.CreateClient();
        using var resp = await sts.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials", ["client_id"] = agent, ["client_secret"] = Secrets[agent]
        }));
        resp.EnsureSuccessStatusCode();
        return (await resp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("access_token").GetString()!;
    }

    // ---- PDP -------------------------------------------------------------------------------------

    public HttpClient PdpClient(string token)
    {
        var c = Pdp.CreateClient();
        c.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return c;
    }

    public async Task<DecisionResponse> DecideAsync(string token, string tool, object args)
    {
        using var pdp = PdpClient(token);
        using var resp = await pdp.PostAsJsonAsync("/v1/decisions", new
        {
            tool,
            arguments = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(JsonSerializer.Serialize(args))
        });
        if (!resp.IsSuccessStatusCode) throw new HttpRequestException($"Decision failed: {(int)resp.StatusCode} {await resp.Content.ReadAsStringAsync()}");
        return (await resp.Content.ReadFromJsonAsync<DecisionResponse>(Json))!;
    }

    public async ValueTask DisposeAsync()
    {
        if (Pdp is not null) await Pdp.DisposeAsync();
        if (Sts is not null) await Sts.DisposeAsync();
        _http.Dispose();
        if (_keycloak is not null) await _keycloak.DisposeAsync();
        if (_openFga is not null) await _openFga.DisposeAsync();
    }
}
