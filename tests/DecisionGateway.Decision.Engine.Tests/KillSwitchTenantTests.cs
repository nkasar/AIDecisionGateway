using System.Security.Claims;
using DecisionGateway.Abstractions;
using DecisionGateway.Decision.Api;
using DecisionGateway.Infrastructure.KillSwitch;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>Kill switches per tenant (P3.9): one tenant's switch stops only its own agents, and its operators only theirs.</summary>
public sealed class KillSwitchTenantTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly DateTimeOffset Now = new(2026, 12, 16, 9, 0, 0, TimeSpan.Zero);

    private static KillSwitchEntry Switch(KillSwitchScope scope, string target, string? tenant = null) =>
        new(scope, target, "incident", "user:secops", Now, tenant);

    [Fact]
    public async Task An_agent_switch_stops_the_agent_of_its_own_tenant_only()
    {
        var ks = new InMemoryKillSwitch();
        await ks.ActivateAsync(Switch(KillSwitchScope.Agent, "invoice-assistant", "fabrikam"), Ct);
        Assert.NotNull(await ks.FindActiveAsync("fabrikam", "invoice-assistant", "invoices.get", Ct));
        Assert.Null(await ks.FindActiveAsync("contoso", "invoice-assistant", "invoices.get", Ct));

        // A switch from before tenants (no tenant) is the default tenant's, and is released as before.
        await ks.ActivateAsync(Switch(KillSwitchScope.Tool, "payments.pay"), Ct);
        Assert.NotNull(await ks.FindActiveAsync("contoso", "invoice-assistant", "payments.pay", Ct));
        Assert.Null(await ks.FindActiveAsync("fabrikam", "report-bot", "payments.pay", Ct));
        Assert.True(await ks.DeactivateAsync(KillSwitchScope.Tool, "payments.pay", Ct));

        Assert.False(await ks.DeactivateAsync(KillSwitchScope.Agent, "invoice-assistant", Ct));     // contoso's: none
        Assert.True(await ks.DeactivateAsync(KillSwitchScope.Agent, "invoice-assistant", "fabrikam", Ct));
    }

    private static AdminCaller Operator(string tenant) =>
        new($"user:op-{tenant}", true, new HashSet<string> { AdminAuth.OperatorRole }, "mfa", Now, false, tenant);

    [Fact]
    public void A_tenants_operators_see_and_change_only_their_own_switches()
    {
        var fabrikam = Operator("fabrikam");
        Assert.False(fabrikam.IsDeploymentOperator);
        Assert.True(fabrikam.MayOperate(Switch(KillSwitchScope.Agent, "report-bot", "fabrikam")));
        Assert.True(fabrikam.MayOperate(Switch(KillSwitchScope.Tenant, "fabrikam")));
        Assert.False(fabrikam.MayOperate(Switch(KillSwitchScope.Tenant, "contoso")));
        Assert.False(fabrikam.MayOperate(Switch(KillSwitchScope.Agent, "report-bot")));             // contoso's
        Assert.False(fabrikam.MaySee(Switch(KillSwitchScope.Agent, "report-bot")));
        Assert.False(fabrikam.MayOperate(Switch(KillSwitchScope.Global, "*")));
        Assert.True(fabrikam.MaySee(Switch(KillSwitchScope.Global, "*")));                         // it stops them too

        var contoso = Operator("contoso");
        Assert.True(contoso.IsDeploymentOperator);
        Assert.True(contoso.MayOperate(Switch(KillSwitchScope.Tenant, "fabrikam")));
        Assert.True(contoso.MayOperate(Switch(KillSwitchScope.Global, "*")));
    }

    [Fact]
    public void The_tenant_comes_from_the_admins_token()
    {
        var person = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("preferred_username", "frank"), new Claim("tid", "fabrikam"), new Claim(ClaimTypes.Role, AdminAuth.OperatorRole)], AdminAuth.PersonType));
        Assert.Equal("fabrikam", AdminCaller.From(person).Tenant);
        var noTid = new ClaimsPrincipal(new ClaimsIdentity([new Claim("preferred_username", "carol")], AdminAuth.PersonType));
        Assert.Equal(Tenancy.Default, AdminCaller.From(noTid).Tenant);
    }

    [Fact]
    public void A_switch_is_audited_in_the_tenant_it_stops()
    {
        Assert.Equal("fabrikam", Switch(KillSwitchScope.Agent, "report-bot", "fabrikam").Stops);
        Assert.Equal("contoso", Switch(KillSwitchScope.Tool, "payments.pay").Stops);
        Assert.Equal("*", Switch(KillSwitchScope.Global, "*").Stops);
    }

    [Theory]
    [InlineData("{\"sub\":\"agent:report-bot\",\"tid\":\"fabrikam\"}", "fabrikam")]
    [InlineData("{\"sub\":\"agent:report-bot\"}", "contoso")]
    [InlineData("{\"tid\":42}", "contoso")]
    [InlineData("not json", "contoso")]
    public void Enforcement_points_find_the_callers_tenant_in_its_token(string payload, string tenant)
    {
        // An enforcement point routes a call to its tenant's tools before the decision service checks the token.
        static string B64(string s) => Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        Assert.Equal(tenant, Tenancy.OfUncheckedToken($"{B64("{\"alg\":\"ES256\"}")}.{B64(payload)}.sig"));
        Assert.Equal(Tenancy.Default, Tenancy.OfUncheckedToken(null));
        Assert.Equal(Tenancy.Default, Tenancy.OfUncheckedToken("opaque-token"));
    }
}
