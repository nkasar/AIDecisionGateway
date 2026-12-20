using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using DecisionGateway.Abstractions;
using DecisionGateway.Approvals.Client;
using DecisionGateway.Registry.Client;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using static DecisionGateway.Decision.Engine.Tests.TestHarness;

namespace DecisionGateway.Decision.Engine.Tests.Security;

/// <summary>
/// Tenant crossing (P3.10): Fabrikam has the same users, agents and tools by name as Contoso, so only the tenant tells
/// them apart. Nothing given to, known of or done by the one may count for the other.
/// </summary>
[Trait("Category", "Security")]
public sealed class TenantCrossingGoldenTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly GatewayPrincipal Contoso = Golden.Alice, Fabrikam = Golden.Alice with { TenantId = "fabrikam" };
    private static readonly DecisionRequest Pay = Call("payments.pay", new { invoiceId = "INV-42", amount = 2500, currency = "USD" });

    /// <summary>The shipped agents and tools, in both tenants.</summary>
    private static IRegistry Twins()
    {
        List<T> Read<T>(string file) => JsonSerializer.Deserialize<List<T>>(
            File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "policies", "manifests", file)), JsonFileRegistry.Json)!;
        var (agents, tools) = (Read<AgentDescriptor>("agents.json"), Read<ToolDescriptor>("tools.json"));
        return new JsonFileRegistry([.. agents, .. agents.Select(a => a with { Tenant = "fabrikam" })],
            [.. tools, .. tools.Select(t => t with { Tenant = "fabrikam" })], Read<DomainList>("domains.json"));
    }

    [Fact]
    public async Task A_grant_of_one_tenant_runs_nothing_in_another()
    {
        var approvals = new FakeApprovals();
        var h = new TestHarness { Registry = Twins(), Approvals = approvals };
        var grant = approvals.Approve(Pay, tenant: "contoso");

        var r = await h.Engine.DecideAsync(Pay with { Approval = grant }, Fabrikam, Ct);
        Assert.Equal((DecisionOutcome.Deny, "APPROVAL.GRANT_MISMATCH"), (r.Decision, r.Reasons[0].Code));
        Assert.Empty(approvals.Used);
        Assert.True(Golden.Permitted((await h.Engine.DecideAsync(Pay with { Approval = grant }, Contoso, Ct)).Decision));

        await h.Engine.DecideAsync(Pay, Fabrikam, Ct);
        Assert.Equal("fabrikam", Assert.Single(approvals.Requests).Tenant);
    }

    [Fact]
    public async Task Taint_and_kill_switches_stay_in_their_tenant()
    {
        using var store = Golden.Shipped();
        var h = new TestHarness { Registry = Twins(), Policy = store };
        Assert.True(Golden.Permitted((await h.Engine.DecideAsync(Golden.Ordinary("mail.read"), Fabrikam, Ct)).Decision));
        Assert.False(Golden.Permitted((await h.Engine.DecideAsync(Golden.Ordinary("email.send"), Fabrikam, Ct)).Decision));
        Assert.True(Golden.Permitted((await h.Engine.DecideAsync(Golden.Ordinary("email.send"), Contoso, Ct)).Decision));

        await h.KillSwitch.ActivateAsync(new KillSwitchEntry(KillSwitchScope.Agent, "invoice-assistant", "incident", "user:secops", DateTimeOffset.UtcNow, "fabrikam"), Ct);
        Assert.Equal("KILLSWITCH.AGENT", (await h.Engine.DecideAsync(Golden.Ordinary("invoices.get"), Fabrikam, Ct)).Reasons[0].Code);
        Assert.True(Golden.Permitted((await h.Engine.DecideAsync(Golden.Ordinary("invoices.get"), Contoso, Ct)).Decision));
    }

    [Fact]
    public async Task A_decision_of_one_tenant_hands_no_result_to_another()
    {
        var h = new TestHarness { Registry = Twins() };
        var decision = await h.Engine.DecideAsync(Golden.Ordinary("invoices.get"), Contoso, Ct);
        var content = new OutputCheckRequest { Content = new JsonObject { ["total"] = 1 }, Kind = "http" };
        Assert.Equal(403, (await h.Output.CheckAsync(decision.DecisionId, Fabrikam, "pep:proxy", content, Ct)).Status);
        Assert.Equal(200, (await h.Output.CheckAsync(decision.DecisionId, Contoso, "pep:proxy", content, Ct)).Status);
    }

    // ---- The signed grant itself ----

    private sealed class Keys(RsaSecurityKey key) : HttpMessageHandler, IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var p = key.Rsa.ExportParameters(false);
            return Task.FromResult(new HttpResponseMessage
            {
                Content = System.Net.Http.Json.JsonContent.Create(new { keys = new[] { new { kty = "RSA", use = "sig", alg = "RS256", kid = key.KeyId,
                    n = Base64UrlEncoder.Encode(p.Modulus), e = Base64UrlEncoder.Encode(p.Exponent) } } })
            });
        }
    }

    private sealed class NoToken : IApprovalTokenSource
    {
        public Task<string> GetTokenAsync(CancellationToken ct) => Task.FromResult("");
        public void Invalidate() { }
    }

    /// <summary>A grant signed by the approval service that names no tenant (as before P3.10) counts for none, not for the default one.</summary>
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("fabrikam")]
    public async Task A_signed_grant_must_name_its_tenant(string? tid)
    {
        var key = new RsaSecurityKey(RSA.Create(2048)) { KeyId = "grants" };
        var options = new ApprovalsOptions { Url = "http://approvals.test" };
        var claims = new Dictionary<string, object>
        {
            ["jti"] = "grt_1", ["approval_id"] = "apr_1", ["sub"] = "user:alice", ["agents"] = new[] { "agent:invoice-assistant" },
            ["tool"] = "payments.pay", ["args_hash"] = "sha256:x"
        };
        if (tid is not null) claims["tid"] = tid;
        var jwt = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = options.GrantIssuer, Audience = options.GrantAudience, TokenType = HttpApprovalGateway.GrantType, Claims = claims,
            Expires = DateTime.UtcNow.AddMinutes(5), SigningCredentials = new SigningCredentials(key, SecurityAlgorithms.RsaSha256)
        });

        var (grant, error) = await new HttpApprovalGateway(new Keys(key), new NoToken(), Options.Create(options), TimeProvider.System).VerifyAsync(jwt, Ct);
        if (string.IsNullOrEmpty(tid)) { Assert.Null(grant); Assert.Contains("tid", error); }
        else Assert.Equal("fabrikam", grant!.Tenant);
    }
}
