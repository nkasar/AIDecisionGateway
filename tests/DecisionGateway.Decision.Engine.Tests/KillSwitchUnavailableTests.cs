using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Encodings.Web;
using DecisionGateway.Abstractions;
using DecisionGateway.Decision.Api;
using DecisionGateway.Infrastructure.Audit;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using static DecisionGateway.Decision.Engine.Tests.TestHarness;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>What each user of the kill switch does when the engaged switches aren't known, or can't be changed.</summary>
public sealed class KillSwitchUnavailableTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Knows nothing (null), or knows its switches but can't release them.</summary>
    private sealed class Broken(KillSwitchEntry? known = null) : IKillSwitch
    {
        public ValueTask<KillSwitchEntry?> FindActiveAsync(string tenant, string? agent, string tool, CancellationToken ct = default) => throw new KillSwitchUnavailableException();
        public ValueTask ActivateAsync(KillSwitchEntry entry, CancellationToken ct = default) => throw new KillSwitchUnavailableException();
        public ValueTask<bool> DeactivateAsync(KillSwitchScope scope, string target, string tenant, CancellationToken ct = default) => throw new InvalidOperationException("store down");
        public ValueTask<IReadOnlyList<KillSwitchEntry>> ListAsync(CancellationToken ct = default) =>
            known is null ? throw new KillSwitchUnavailableException() : ValueTask.FromResult<IReadOnlyList<KillSwitchEntry>>([known]);
    }

    [Fact]
    public async Task A_call_is_refused_whatever_the_tier()
    {
        var ctx = new DecisionContext { Request = new DecisionRequest { Tool = "kb.search" }, Principal = Delegated("alice", "support-copilot"), Now = DateTimeOffset.UtcNow };
        var denied = Assert.IsType<StageResult.DenyResult>(await new KillSwitchStage(new Broken()).EvaluateAsync(ctx, Ct));
        Assert.Equal("KILLSWITCH.UNAVAILABLE", denied.Reason.Code);
    }

    [Fact]
    public async Task No_tool_is_listed()
    {
        var h = new TestHarness();
        var alice = Delegated("alice", "invoice-assistant", "invoices.read", "payments.pay", "email.send");
        Assert.NotEmpty(await new ToolVisibility(h.Registry, h.KillSwitch, h.Fga, TimeProvider.System).VisibleToolsAsync(alice, Ct));
        Assert.Empty(await new ToolVisibility(h.Registry, new Broken(), h.Fga, TimeProvider.System).VisibleToolsAsync(alice, Ct));
    }

    [Fact]
    public async Task The_object_filter_keeps_nothing_and_says_why()
    {
        var h = new TestHarness();
        var bob = Delegated("bob", "support-copilot") with { Groups = ["support"] };
        var r = (await (new ObjectFilter(h.Registry, new Broken(), h.Fga, h.Audit, Options.Create(new FilterOptions()), TimeProvider.System, h.Revocations))
            .FilterAsync(bob, new FilterRequest { Relation = "can_read", Objects = ["kb_article:KB-101"], Tool = "kb.search" }, null, Ct)).Response!;
        Assert.Equal((DecisionOutcome.Deny, "KILLSWITCH.UNAVAILABLE", 0), (r.Decision, r.Reasons[0].Code, r.Allowed.Count));
        Assert.Equal(0, h.Fga.Calls);
    }

    /// <summary>Signs every request in as a machine admin.</summary>
    private sealed class Admin(IOptionsMonitor<AuthenticationSchemeOptions> o, ILoggerFactory l, UrlEncoder e) : AuthenticationHandler<AuthenticationSchemeOptions>(o, l, e)
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync() => Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "gateway-admin"), new Claim("scope", "gateway.admin")], "test")), Scheme.Name)));
    }

    private static async Task<(WebApplication App, HttpClient Http, InMemoryAuditSink Audit)> AdminApiAsync(
        IKillSwitch killSwitch, IAuditSink? store = null, AuditBacklog? backlog = null)
    {
        var b = WebApplication.CreateSlimBuilder();
        b.WebHost.UseUrls("http://127.0.0.1:0");
        b.Services.ConfigureHttpJsonOptions(o => o.SerializerOptions.Converters.Add(new System.Text.Json.Serialization.JsonStringEnumConverter()));
        b.Services.AddAuthentication()
            .AddScheme<AuthenticationSchemeOptions, Admin>(JwtBearerDefaults.AuthenticationScheme, null)
            .AddScheme<AuthenticationSchemeOptions, Admin>(AdminAuth.UserScheme, null);
        b.Services.AddAuthorizationBuilder().AddAdminPolicies();
        var audit = new InMemoryAuditSink();
        b.Services.AddSingleton(killSwitch).AddSingleton(store ?? audit).AddSingleton(TimeProvider.System);
        if (backlog is not null) b.Services.AddSingleton(backlog);
        var app = b.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapAdminEndpoints();
        await app.StartAsync(Ct);
        return (app, new HttpClient { BaseAddress = new Uri(app.Urls.First()) }, audit);
    }

    [Fact]
    public async Task The_admin_api_answers_503_when_switches_cannot_be_read_or_stored()
    {
        var (app, http, audit) = await AdminApiAsync(new Broken());
        await using var _ = app;
        using var __ = http;
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await http.GetAsync("/v1/killswitch", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await http.PostAsJsonAsync("/v1/killswitch", new { scope = "Tool", target = "kb.search", reason = "incident" }, Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await http.DeleteAsync("/v1/killswitch/Tool/kb.search", Ct)).StatusCode);
        Assert.Empty((await audit.SearchAsync(new AuditQuery { Limit = 10 }, Ct)).Items);   // nothing was engaged or released, so nothing says so
    }

    [Fact]
    public async Task A_switch_engaged_while_the_audit_is_down_is_recorded_later()
    {
        var store = new AuditBacklogTests.Store { Down = true };
        var backlog = AuditBacklogTests.Backlog(store);
        var (app, http, _) = await AdminApiAsync(new DecisionGateway.Infrastructure.KillSwitch.InMemoryKillSwitch(), store, backlog);
        await using var __ = app;
        using var ___ = http;
        var r = await http.PostAsJsonAsync("/v1/killswitch", new { scope = "Tool", target = "kb.search", reason = "incident" }, Ct);
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Contains("\"auditId\":null", await r.Content.ReadAsStringAsync(Ct));   // not stored yet

        store.Down = false;
        Assert.True(await backlog.DrainAsync(Ct));
        Assert.Equal("KILLSWITCH.ENGAGED", Assert.Single(await store.RecentAsync(10, Ct)).Reasons[0].Code);
    }

    [Fact]
    public async Task A_release_that_fails_answers_503_and_the_audit_ends_with_the_switch_engaged()
    {
        var (app, http, audit) = await AdminApiAsync(new Broken(new KillSwitchEntry(KillSwitchScope.Tool, "kb.search", "incident", "user:bob", DateTimeOffset.UtcNow, Tenancy.Default)));
        await using var _ = app;
        using var __ = http;
        var r = await http.DeleteAsync("/v1/killswitch/Tool/kb.search", Ct);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, r.StatusCode);
        Assert.Contains("stays engaged", await r.Content.ReadAsStringAsync(Ct));
        var records = (await audit.SearchAsync(new AuditQuery { Limit = 10 }, Ct)).Items.OrderBy(i => i.Sequence).Select(i => i.Reasons[0]).ToList();
        Assert.Equal(["KILLSWITCH.RELEASED", "KILLSWITCH.ENGAGED"], records.Select(x => x.Code));
        Assert.Contains("release failed", records[1].Message);
    }
}
