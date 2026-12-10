using DecisionGateway.Abstractions;
using DecisionGateway.Registry.Client;
using DecisionGateway.Sts;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>P1.8: the STS issues tokens only to agents the registry lists as Approved, and service tokens for the registry.</summary>
public sealed class StsRegistryTests
{
    private static TokenService Sts(params AgentDescriptor[] agents)
    {
        var o = Options.Create(TokenServiceTests.Options_());
        o.Value.Clients.Add(new StsClient { ClientId = "pdp", ClientSecret = "s5", GrantTypes = ["client_credentials"], Subject = "service:pdp", ServiceAudiences = ["registry"] });
        var registry = new JsonFileRegistry(agents, []);
        return new TokenService(o, new SigningKeyStore(o), TimeProvider.System, null, registry, registry);
    }

    private static AgentDescriptor Agent(string id, LifecycleStatus status) => new() { Id = id, Owner = "group:x", Status = status };

    [Fact]
    public async Task Approved_agents_get_tokens()
    {
        var sts = Sts(Agent("invoice-assistant", LifecycleStatus.Approved), Agent("report-bot", LifecycleStatus.Approved));
        await sts.CheckAgentAsync(sts.AuthenticateClient("invoice-assistant", "s1"), ct: TestContext.Current.CancellationToken);
        await sts.CheckAgentAsync(sts.AuthenticateClient("report-bot", "s3"), ct: TestContext.Current.CancellationToken);
    }

    [Theory]
    [InlineData(LifecycleStatus.Suspended)]
    [InlineData(LifecycleStatus.Retired)]
    [InlineData(LifecycleStatus.PendingReview)]
    [InlineData(LifecycleStatus.Draft)]
    public async Task Agents_that_are_not_approved_are_refused(LifecycleStatus status)
    {
        var sts = Sts(Agent("report-bot", status));
        var e = await Assert.ThrowsAsync<TokenError>(() => sts.CheckAgentAsync(sts.AuthenticateClient("report-bot", "s3"), ct: TestContext.Current.CancellationToken));
        Assert.Equal("unauthorized_client", e.Error);
        Assert.Contains(status.ToString(), e.Message);
    }

    [Fact]
    public async Task Unregistered_agents_are_refused_but_non_agent_clients_are_not_checked()
    {
        var sts = Sts();
        var e = await Assert.ThrowsAsync<TokenError>(() => sts.CheckAgentAsync(sts.AuthenticateClient("support-copilot", "s2"), ct: TestContext.Current.CancellationToken));
        Assert.Contains("not registered", e.Message);
        await sts.CheckAgentAsync(sts.AuthenticateClient("gateway-proxy", "s4"), ct: TestContext.Current.CancellationToken); // enforcement point
        await sts.CheckAgentAsync(sts.AuthenticateClient("pdp", "s5"), ct: TestContext.Current.CancellationToken);           // service
    }

    [Fact]
    public void Services_get_registry_tokens_with_only_the_registry_scope()
    {
        var sts = Sts();
        var token = new JsonWebToken(sts.ClientCredentials(sts.AuthenticateClient("pdp", "s5"), null, "registry").AccessToken);
        Assert.Equal(["registry"], token.Audiences);
        Assert.Equal("registry.read", token.GetPayloadValue<string>("scope"));
        Assert.Equal("service:pdp", token.Subject);
        // An agent may not ask for that audience.
        Assert.Equal("invalid_target", Assert.Throws<TokenError>(() => sts.ClientCredentials(sts.AuthenticateClient("report-bot", "s3"), null, "registry")).Error);
        Assert.Equal("invalid_scope", Assert.Throws<TokenError>(() => sts.ClientCredentials(sts.AuthenticateClient("pdp", "s5"), "registry.admin", "registry")).Error);
    }
}
