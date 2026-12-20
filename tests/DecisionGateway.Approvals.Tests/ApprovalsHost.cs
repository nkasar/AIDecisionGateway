using System.Net.Http.Headers;
using System.Security.Cryptography;
using DecisionGateway.Approvals.Api;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Npgsql;
using Testcontainers.PostgreSql;

[assembly: AssemblyFixture(typeof(DecisionGateway.Approvals.Tests.ApprovalsHost))]

namespace DecisionGateway.Approvals.Tests;

/// <summary>Records the notices the service sends (instead of email).</summary>
public sealed class CapturingNotifier : DecisionGateway.Approvals.Api.Domain.INotifier
{
    public System.Collections.Concurrent.ConcurrentQueue<DecisionGateway.Approvals.Api.Domain.ApprovalNotice> Sent { get; } = new();
    public Task NotifyAsync(DecisionGateway.Approvals.Api.Domain.ApprovalNotice notice, CancellationToken ct) { Sent.Enqueue(notice); return Task.CompletedTask; }
}

/// <summary>A clock tests move by hand.</summary>
/// <summary>Plays Keycloak's CIBA and the user's device: records what was sent, and answers polls as a test says.</summary>
public sealed class FakeCiba : DecisionGateway.Approvals.Api.Domain.ICibaClient
{
    public System.Collections.Concurrent.ConcurrentQueue<(string User, string BindingMessage, string AuthReqId)> Sent { get; } = new();
    public System.Collections.Concurrent.ConcurrentDictionary<string, DecisionGateway.Approvals.Api.Domain.CibaPoll> Answers { get; } = new();
    private int _n;

    public bool Enabled => true;

    public Task<DecisionGateway.Approvals.Api.Domain.CibaStart> StartAsync(string user, string bindingMessage, CancellationToken ct)
    {
        if (user == "nobody")
            throw new DecisionGateway.Approvals.Api.Domain.ApprovalException(502, "CONFIRMATION_UNAVAILABLE", "invalid_user");
        var id = $"req-{Interlocked.Increment(ref _n)}";
        Sent.Enqueue((user, bindingMessage, id));
        return Task.FromResult(new DecisionGateway.Approvals.Api.Domain.CibaStart(id, 120, 0)); // poll at once
    }

    public Task<DecisionGateway.Approvals.Api.Domain.CibaPoll> PollAsync(string authReqId, CancellationToken ct) =>
        Task.FromResult(Answers.TryGetValue(authReqId, out var a) ? a : new DecisionGateway.Approvals.Api.Domain.CibaPoll(DecisionGateway.Approvals.Api.Domain.CibaState.Pending));
}

public sealed class ManualClock : TimeProvider
{
    public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;
    public override DateTimeOffset GetUtcNow() => Now;
}

/// <summary>
/// The approval service in-process against PostgreSQL in a container. Tokens are signed with a test key both JWT
/// schemes trust, so no Keycloak or STS is needed. Tests use distinct arguments, so they never share a request.
/// </summary>
public sealed class ApprovalsHost : IAsyncLifetime
{
    public const string UserIssuer = "http://keycloak.test/realms/gateway", StsIssuer = "https://sts.test";

    private readonly RsaSecurityKey _key = new(RSA.Create(2048)) { KeyId = "test" };
    private PostgreSqlContainer _pg = null!;

    public WebApplicationFactory<Program> App { get; private set; } = null!;
    public CapturingNotifier Notices { get; } = new();
    public FakeCiba Ciba { get; } = new();
    public string ConnectionString { get; private set; } = "";

    public async ValueTask InitializeAsync()
    {
        _pg = new PostgreSqlBuilder("postgres:17-alpine").WithDatabase("approvaldb").WithUsername("gateway").WithPassword("dev-only-password").Build();
        await _pg.StartAsync();
        ConnectionString = _pg.GetConnectionString();
        App = CreateApp();
        _ = App.Server; // migrate
    }

    /// <summary>Another instance, optionally on its own database and clock (expiry tests move time).</summary>
    public WebApplicationFactory<Program> CreateApp(string? database = null, TimeProvider? clock = null) =>
        new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseEnvironment("Development");
            b.UseSetting("ConnectionStrings:approvaldb", database is null ? ConnectionString
                : new NpgsqlConnectionStringBuilder(ConnectionString) { Database = database }.ConnectionString);
            b.UseSetting("Approvals:Auth:Users:Issuer", UserIssuer);
            b.UseSetting("Approvals:Auth:Services:Issuer", StsIssuer);
            b.ConfigureTestServices(s =>
            {
                if (clock is not null) s.AddSingleton(clock);
                s.AddSingleton<DecisionGateway.Approvals.Api.Domain.INotifier>(Notices);
                // Confirmations: a fake device, polled by the tests themselves (no background poller).
                s.AddSingleton<DecisionGateway.Approvals.Api.Domain.ICibaClient>(Ciba);
                s.Remove(s.Single(d => d.ImplementationType == typeof(DecisionGateway.Approvals.Api.Domain.CibaPollService)));
                foreach (var (scheme, issuer) in new[] { (ApprovalsAuth.UserScheme, UserIssuer), (ApprovalsAuth.ServiceScheme, StsIssuer) })
                    s.PostConfigure<JwtBearerOptions>(scheme, o =>
                    {
                        o.Configuration = new OpenIdConnectConfiguration { Issuer = issuer };
                        o.TokenValidationParameters.IssuerSigningKey = _key;
                    });
            });
        });

    /// <summary>
    /// A person signed in through Keycloak, with realm roles and groups. By default with MFA just now (amr pwd, otp), as the
    /// portal's sign-in does for users with an authenticator; <paramref name="mfa"/> false is a password-only sign-in.
    /// </summary>
    public HttpClient User(string name, string[] roles, string[]? groups = null, WebApplicationFactory<Program>? app = null,
                           bool mfa = true, DateTimeOffset? signedInAt = null, string? tenant = null) =>
        Client(UserToken(name, roles, groups, mfa, signedInAt, tenant), app);

    /// <summary>An approver of another tenant (their token carries <c>tid</c>).</summary>
    public HttpClient ApproverOf(string tenant, string name) => User(name, [ApprovalsAuth.ApproverRole], tenant: tenant);

    public HttpClient Approver(string name, params string[] groups) => User(name, [ApprovalsAuth.ApproverRole], groups);

    public string UserToken(string name, string[] roles, string[]? groups = null, bool mfa = true, DateTimeOffset? signedInAt = null, string? tenant = null) =>
        Sign(new Dictionary<string, object>(tenant is null ? [] : [new("tid", tenant)])
        {
            ["sub"] = Guid.NewGuid().ToString(), ["preferred_username"] = name, ["roles"] = roles, ["groups"] = groups ?? [],
            ["amr"] = mfa ? new[] { "pwd", "otp" } : new[] { "pwd" },
            ["auth_time"] = (signedInAt ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds()
        }, UserIssuer, "approvals-api", "JWT");

    /// <summary>The decision service, with a Gateway STS token for the approval service.</summary>
    public HttpClient Service(string scope = "approvals.write", WebApplicationFactory<Program>? app = null) => Client(ServiceToken(scope), app);

    public string ServiceToken(string scope = "approvals.write") => Sign(new Dictionary<string, object>
    {
        ["sub"] = "service:pdp", ["client_id"] = "pdp", ["scope"] = scope
    }, StsIssuer, "approvals", "at+jwt");

    public HttpClient Anonymous() => App.CreateClient();

    private HttpClient Client(string token, WebApplicationFactory<Program>? app)
    {
        var c = (app ?? App).CreateClient();
        c.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return c;
    }

    private string Sign(Dictionary<string, object> claims, string issuer, string audience, string type) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Issuer = issuer, Audience = audience, Claims = claims, TokenType = type,
        Expires = DateTime.UtcNow.AddDays(1),
        SigningCredentials = new SigningCredentials(_key, SecurityAlgorithms.RsaSha256)
    });

    public async ValueTask DisposeAsync()
    {
        if (App is not null) await App.DisposeAsync();
        if (_pg is not null) await _pg.DisposeAsync();
    }
}
