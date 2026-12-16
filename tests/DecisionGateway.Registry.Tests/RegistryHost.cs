using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using DecisionGateway.Registry.Api;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Testcontainers.PostgreSql;

[assembly: AssemblyFixture(typeof(DecisionGateway.Registry.Tests.RegistryHost))]

namespace DecisionGateway.Registry.Tests;

/// <summary>
/// The registry API in-process against PostgreSQL in a container. Tokens are signed with a test key that both JWT
/// schemes trust, so no Keycloak or STS is needed. Each test class resets the database to the seeded manifests.
/// </summary>
public sealed class RegistryHost : IAsyncLifetime
{
    public const string UserIssuer = "http://keycloak.test/realms/gateway", StsIssuer = "https://sts.test";

    private readonly RsaSecurityKey _key = new(RSA.Create(2048)) { KeyId = "test" };
    private PostgreSqlContainer _pg = null!;

    public WebApplicationFactory<Program> App { get; private set; } = null!;
    public string ConnectionString { get; private set; } = "";

    public async ValueTask InitializeAsync()
    {
        _pg = new PostgreSqlBuilder("postgres:17-alpine").WithDatabase("registrydb").WithUsername("gateway").WithPassword("dev-only-password").Build();
        await _pg.StartAsync();
        ConnectionString = _pg.GetConnectionString();
        App = CreateApp();
        _ = App.Server; // migrate + seed
    }

    public WebApplicationFactory<Program> CreateApp(string? database = null) => new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
    {
        b.UseEnvironment("Development");
        b.UseSetting("ConnectionStrings:registrydb", database ?? ConnectionString);
        b.UseSetting("Registry:Auth:Users:Issuer", UserIssuer);
        b.UseSetting("Registry:Auth:Services:Issuer", StsIssuer);
        b.ConfigureTestServices(s =>
        {
            foreach (var (scheme, issuer) in new[] { (RegistryAuth.UserScheme, UserIssuer), (RegistryAuth.ServiceScheme, StsIssuer) })
                s.PostConfigure<JwtBearerOptions>(scheme, o =>
                {
                    o.Configuration = new OpenIdConnectConfiguration { Issuer = issuer };
                    o.TokenValidationParameters.IssuerSigningKey = _key;
                });
        });
    });

    /// <summary>A person signed in through Keycloak, e.g. <c>User("alice", "registry.editor", "registry.approver")</c>.</summary>
    public HttpClient User(string name, params string[] roles) => UserOf(App, name, null, roles);

    /// <summary>A person of <paramref name="tenant"/> (the token's <c>tid</c>; none: the default tenant), on <paramref name="app"/>.</summary>
    public HttpClient UserOf(WebApplicationFactory<Program> app, string name, string? tenant, params string[] roles)
    {
        var claims = new Dictionary<string, object> { ["sub"] = Guid.NewGuid().ToString(), ["preferred_username"] = name, ["roles"] = roles };
        if (tenant is not null) claims["tid"] = tenant;
        return Client(Sign(claims, UserIssuer, "registry-api", "JWT"), app);
    }

    /// <summary>A gateway service with a Gateway STS token for the registry.</summary>
    public HttpClient Service(string scope = "registry.read") => ServiceOf(App, scope);

    public HttpClient ServiceOf(WebApplicationFactory<Program> app, string scope = "registry.read") => Client(Sign(new Dictionary<string, object>
    {
        ["sub"] = "service:pdp", ["client_id"] = "pdp", ["scope"] = scope, ["tid"] = "contoso"
    }, StsIssuer, "registry", "at+jwt"), app);

    public HttpClient Anonymous() => App.CreateClient();

    private static HttpClient Client(string token, WebApplicationFactory<Program> app)
    {
        var c = app.CreateClient();
        c.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return c;
    }

    private string Sign(Dictionary<string, object> claims, string issuer, string audience, string type) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Issuer = issuer, Audience = audience, Claims = claims, TokenType = type,
        Expires = DateTime.UtcNow.AddMinutes(10),
        SigningCredentials = new SigningCredentials(_key, SecurityAlgorithms.RsaSha256)
    });

    public async ValueTask DisposeAsync()
    {
        if (App is not null) await App.DisposeAsync();
        if (_pg is not null) await _pg.DisposeAsync();
    }
}
