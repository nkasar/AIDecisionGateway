using System.Security.Claims;
using System.Text.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.Decision.Engine;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Mvc;

namespace DecisionGateway.Decision.Api;

/// <summary>
/// Who may use the admin APIs (P2.5). Two kinds of caller:
/// <list type="bullet">
/// <item><b>People</b> in the admin portal: Keycloak access tokens with audience <c>gateway-admin-api</c>. Realm role
/// <c>audit.reader</c> searches the audit; <c>gateway.operator</c> engages and releases kill switches, after a recent MFA
/// sign-in (step-up, RFC 9470).</item>
/// <item><b>Scripts</b>: Gateway STS tokens with scope <c>gateway.admin</c>, as in Phase 1. A machine has no sign-in to
/// step up, so its scope is enough.</item>
/// </list>
/// </summary>
public static class AdminAuth
{
    public const string UserScheme = "user";
    /// <summary>The authentication type of identities from <see cref="UserScheme"/>, to tell people from machines.</summary>
    public const string PersonType = "keycloak";
    public const string AuditPolicy = "audit", OperatorPolicy = "operator", AdminReadPolicy = "admin.read", PersonPolicy = "person";
    public const string AuditReaderRole = "audit.reader", OperatorRole = "gateway.operator";

    public static Microsoft.AspNetCore.Authentication.AuthenticationBuilder AddAdminUsers(this Microsoft.AspNetCore.Authentication.AuthenticationBuilder auth, IConfiguration configuration)
    {
        var users = configuration.GetSection("Gateway:Auth:Users");
        auth.AddJwtBearer(UserScheme, o =>
        {
            o.MapInboundClaims = false;
            o.MetadataAddress = users["MetadataAddress"] ?? "http://localhost:8081/realms/gateway/.well-known/openid-configuration";
            o.RequireHttpsMetadata = users.GetValue("RequireHttpsMetadata", true);
            o.TokenValidationParameters.ValidIssuer = users["Issuer"] ?? "http://localhost:8081/realms/gateway";
            o.TokenValidationParameters.ValidAudience = users["Audience"] ?? "gateway-admin-api";
            o.TokenValidationParameters.NameClaimType = "preferred_username";
            o.TokenValidationParameters.RoleClaimType = "roles";
            o.TokenValidationParameters.ValidAlgorithms = ["RS256"];   // the realm's keys; nothing else, not even by accident (P3.10)
            o.TokenValidationParameters.AuthenticationType = PersonType;
            o.TokenValidationParameters.ClockSkew = TimeSpan.FromSeconds(30);
        });
        return auth;
    }

    public static void AddAdminPolicies(this Microsoft.AspNetCore.Authorization.AuthorizationBuilder policies)
    {
        string[] schemes = [JwtBearerDefaults.AuthenticationScheme, UserScheme];
        policies
            .AddPolicy(AuditPolicy, p => p.AddAuthenticationSchemes(schemes).RequireAuthenticatedUser()
                .RequireAssertion(c => AdminCaller.From(c.User) is { CanReadAudit: true }))
            .AddPolicy(OperatorPolicy, p => p.AddAuthenticationSchemes(schemes).RequireAuthenticatedUser()
                .RequireAssertion(c => AdminCaller.From(c.User) is { CanOperate: true }))
            .AddPolicy(AdminReadPolicy, p => p.AddAuthenticationSchemes(schemes).RequireAuthenticatedUser()
                .RequireAssertion(c => AdminCaller.From(c.User) is { CanReadAudit: true } or { CanOperate: true }))
            // Any person signed in to Keycloak, whatever their roles: the Consent Center is for everyone (P2.6).
            .AddPolicy(PersonPolicy, p => p.AddAuthenticationSchemes(UserScheme).RequireAuthenticatedUser()
                .RequireAssertion(c => AdminCaller.From(c.User) is { IsPerson: true }));
    }
}

/// <summary>The caller of an admin API: a person signed in to Keycloak, or a script with an STS admin token.</summary>
public sealed record AdminCaller(string Actor, bool IsPerson, IReadOnlySet<string> Roles, string? Acr, DateTimeOffset? AuthTime, bool IsMachineAdmin,
    string Tenant = Tenancy.Default)
{
    /// <summary>Records of the whole deployment (not one tenant's), such as policy changes and global kill switches.</summary>
    public const string DeploymentTenant = "*";

    public bool CanReadAudit => IsMachineAdmin || Roles.Contains(AdminAuth.AuditReaderRole);

    /// <summary>
    /// Whose audit this caller reads (P3.9): their own tenant's. People of the default tenant (the deployment's operator)
    /// also read the deployment's own records; machine admins read everything. Null: every tenant.
    /// </summary>
    public IReadOnlyCollection<string>? AuditTenants => IsMachineAdmin ? null
        : Tenant == Tenancy.Default ? [Tenant, DeploymentTenant] : [Tenant];

    public bool MaySee(AuditRecord r) => AuditTenants is not { } t || t.Contains(r.Tenant);

    /// <summary>Runs the deployment, not one tenant: machine admins, and people of the default tenant (P3.9).</summary>
    public bool IsDeploymentOperator => IsMachineAdmin || Tenant == Tenancy.Default;

    /// <summary>
    /// The kill switches this caller may see, engage and release: every one for the deployment's operators; for anyone
    /// else, their own tenant's (they see a global switch, which stops them too, but can't change it).
    /// </summary>
    public bool MayOperate(KillSwitchEntry e) => IsDeploymentOperator || e.Stops == Tenant;

    public bool MaySee(KillSwitchEntry e) => MayOperate(e) || e.Scope == KillSwitchScope.Global;
    public bool CanOperate => IsMachineAdmin || Roles.Contains(AdminAuth.OperatorRole);

    public static AdminCaller From(ClaimsPrincipal user)
    {
        if (user.Identities.FirstOrDefault(i => i.IsAuthenticated && i.AuthenticationType == AdminAuth.PersonType) is { } person)
        {
            string? Claim(string type) => person.FindFirst(type)?.Value;
            return new AdminCaller(
                Claim("preferred_username") is { Length: > 0 } name ? $"user:{name}" : Claim("sub") ?? "unknown",
                IsPerson: true,
                person.FindAll("roles").Select(c => c.Value).ToHashSet(StringComparer.Ordinal),
                AuthStrength.FromIdp(Claim("acr"), person.FindAll("amr").Select(c => c.Value)),
                long.TryParse(Claim("auth_time") ?? Claim("iat"), out var at) ? DateTimeOffset.FromUnixTimeSeconds(at) : null,
                IsMachineAdmin: false,
                Tenant: Claim("tid") is { Length: > 0 } tid ? tid : Tenancy.Default);
        }
        var machine = user.Identities.FirstOrDefault(i => i.IsAuthenticated && i.AuthenticationType != AdminAuth.PersonType);
        var admin = machine?.FindAll("scope").Any(s => s.Value.Split(' ').Contains("gateway.admin")) == true;
        return new AdminCaller(machine?.FindFirst("sub")?.Value ?? "unknown", false, new HashSet<string>(), null, null, admin,
            machine?.FindFirst("tid")?.Value is { Length: > 0 } t ? t : Tenancy.Default);
    }

    /// <summary>A person changing a kill switch needs a recent MFA sign-in; a machine with the admin scope doesn't.</summary>
    public StepUpChallenge? NeedsStepUp(StepUpPolicy policy, DateTimeOffset now) =>
        !IsPerson || AuthStrength.Meets(Acr, AuthTime, policy, now) ? null : new StepUpChallenge(policy.Acr, policy.MaxAgeSeconds);
}

public sealed class AdminOptions
{
    public const string Section = "Gateway:Admin";
    /// <summary>How recent an operator's MFA sign-in must be to engage or release a kill switch.</summary>
    public int OperatorStepUpMaxAgeSeconds { get; set; } = 600;
}

/// <param name="Tenant">Whose agent or tool to stop: only the deployment's operators may name another tenant (P3.9).</param>
public sealed record KillSwitchRequest(KillSwitchScope Scope, string? Target, string? Reason, string? Tenant = null);

/// <summary>Audit search, decision detail and the kill switch (P2.5): what the admin portal's Audit and Kill switch screens use.</summary>
public static class AdminEndpoints
{
    public static void MapAdminEndpoints(this WebApplication app)
    {
        app.MapGet("/v1/admin/me", (ClaimsPrincipal user, Microsoft.Extensions.Options.IOptions<AdminOptions> o, TimeProvider clock) =>
        {
            var c = AdminCaller.From(user);
            return Results.Ok(new
            {
                actor = c.Actor, tenant = c.Tenant, roles = c.Roles.Order(StringComparer.Ordinal), canReadAudit = c.CanReadAudit, canOperate = c.CanOperate,
                // Whether engaging or releasing a switch would first ask this person to sign in again.
                stepUpToOperate = c.CanOperate && c.NeedsStepUp(OperatorPolicy(o.Value), clock.GetUtcNow()) is not null
            });
        }).RequireAuthorization(AdminAuth.AdminReadPolicy);

        // ---- Audit ----
        var audit = app.MapGroup("/v1/audit").RequireAuthorization(AdminAuth.AuditPolicy);
        // P3.9: each admin reads their own tenant's audit (AdminCaller.AuditTenants); another tenant's record is "not found".
        audit.MapGet("/decisions", async (IAuditSink a, HttpContext http, string? agent, string? user, string? subject, string? tool, string? outcome,
            string? approvalId, DateTimeOffset? from, DateTimeOffset? to, long? before, int? limit, CancellationToken ct) =>
        {
            DecisionOutcome? o = null;
            if (!string.IsNullOrWhiteSpace(outcome))
            {
                if (!Enum.TryParse<DecisionOutcome>(outcome, ignoreCase: true, out var parsed))
                    return Results.Problem($"outcome must be one of {string.Join(", ", Enum.GetNames<DecisionOutcome>())}.", statusCode: 400);
                o = parsed;
            }
            return Results.Ok(await a.SearchAsync(new AuditQuery
            {
                Agent = agent, Subject = subject ?? user, Tool = tool, Outcome = o, ApprovalId = approvalId,
                From = from, To = to, Before = before, Limit = limit ?? 50, Tenants = AdminCaller.From(http.User).AuditTenants
            }, ct));
        });
        audit.MapGet("/decisions/{id}", async (string id, HttpContext http, IAuditSink a, CancellationToken ct) =>
            await a.GetAsync(id, ct) is { } r && AdminCaller.From(http.User).MaySee(r) ? Results.Ok(r) : Results.NotFound());
        audit.MapGet("/decisions/{id}/check", async (string id, HttpContext http, IAuditSink a, CancellationToken ct) =>
            await a.GetAsync(id, ct) is { } r && AdminCaller.From(http.User).MaySee(r) && await a.CheckAsync(id, ct) is { } c
                ? Results.Ok(c) : Results.NotFound());
        // The deployment's operators verify every chain; anyone else their tenant's.
        audit.MapGet("/verify", async (IAuditSink a, HttpContext http, CancellationToken ct) =>
        {
            var caller = AdminCaller.From(http.User);
            return Results.Ok(caller.AuditTenants is not { } t || t.Contains(AdminCaller.DeploymentTenant)
                ? await a.VerifyAsync(ct) : await a.VerifyAsync(caller.Tenant, ct));
        });

        // ---- Kill switch ----
        var ks = app.MapGroup("/v1/killswitch");
        ks.AddEndpointFilter(async (c, next) =>
        {
            try { return await next(c); }
            catch (KillSwitchUnavailableException ex) { return Results.Problem(ex.Message, statusCode: 503); }
        });
        ks.MapGet("/", async (IKillSwitch k, HttpContext http, CancellationToken ct) =>
                Results.Ok((await k.ListAsync(ct)).Where(AdminCaller.From(http.User).MaySee)))
            .RequireAuthorization(AdminAuth.AdminReadPolicy);
        ks.MapPost("/", async (KillSwitchRequest body, HttpContext http, IKillSwitch k, IAuditSink audit, [FromServices] AuditBacklog? backlog,
            Microsoft.Extensions.Options.IOptions<AdminOptions> o, TimeProvider clock, ILoggerFactory logs, CancellationToken ct) =>
        {
            var caller = AdminCaller.From(http.User);
            if (caller.NeedsStepUp(OperatorPolicy(o.Value), clock.GetUtcNow()) is { } challenge) return StepUp(http, challenge);
            var target = body.Scope == KillSwitchScope.Global ? "*" : body.Target?.Trim();
            if (string.IsNullOrWhiteSpace(target)) return Results.Problem("target is required unless scope is Global.", statusCode: 400);
            if (string.IsNullOrWhiteSpace(body.Reason)) return Results.Problem("Say why the switch is engaged (reason).", statusCode: 400);

            var tenant = body.Scope is KillSwitchScope.Agent or KillSwitchScope.Tool
                ? (caller.IsDeploymentOperator && !string.IsNullOrWhiteSpace(body.Tenant) ? body.Tenant.Trim() : caller.Tenant) : null;
            var entry = new KillSwitchEntry(body.Scope, target, body.Reason.Trim(), caller.Actor, clock.GetUtcNow(), tenant);
            if (!caller.MayOperate(entry))
                return Results.Problem($"Only the deployment's operators can stop {(entry.Scope == KillSwitchScope.Global ? "everything" : $"tenant {entry.Stops}")}.", statusCode: 403);
            // Stopping traffic comes first: if the audit is down, the switch still engages, and the response says it wasn't recorded.
            await k.ActivateAsync(entry, ct);
            var recorded = await TryAuditAsync(audit, Record(entry.Scope, entry.Target, caller.Actor, engaged: true, entry.Reason, clock, entry.Stops), logs, ct, backlog);
            return Results.Ok(new { entry.Scope, entry.Target, entry.Tenant, entry.Reason, entry.ActivatedBy, entry.ActivatedAt, auditId = recorded?.DecisionId });
        }).RequireAuthorization(AdminAuth.OperatorPolicy);
        // ?tenant= names another tenant's agent or tool switch (the deployment's operators only); by default, the caller's.
        ks.MapDelete("/{scope}/{target}", async (KillSwitchScope scope, string target, string? reason, string? tenant, HttpContext http, IKillSwitch k,
            IAuditSink audit, [FromServices] AuditBacklog? backlog, Microsoft.Extensions.Options.IOptions<AdminOptions> o, TimeProvider clock, ILoggerFactory logs, CancellationToken ct) =>
        {
            var caller = AdminCaller.From(http.User);
            if (caller.NeedsStepUp(OperatorPolicy(o.Value), clock.GetUtcNow()) is { } challenge) return StepUp(http, challenge);
            var whose = caller.IsDeploymentOperator && !string.IsNullOrWhiteSpace(tenant) ? tenant.Trim() : caller.Tenant;
            var entry = (await k.ListAsync(ct)).FirstOrDefault(e => e.Scope == scope && e.Target == target
                && (scope is not (KillSwitchScope.Agent or KillSwitchScope.Tool) || (e.Tenant ?? Tenancy.Default) == whose));
            if (entry is null || !caller.MaySee(entry)) return Results.NotFound();
            if (!caller.MayOperate(entry)) return Results.Problem("Only the deployment's operators can release this switch.", statusCode: 403);
            // Turning traffic back on must be recorded first: no audit, no release.
            var record = Record(scope, target, caller.Actor, engaged: false, string.IsNullOrWhiteSpace(reason) ? "not given" : reason.Trim(), clock, entry.Stops);
            try { await audit.AppendAsync(record, ct); }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logs.CreateLogger(typeof(AdminEndpoints)).LogError(ex, "Could not audit releasing {Scope} {Target}", scope, target);
                return Results.Problem("The audit store is unavailable, so the switch stays engaged.", statusCode: 503);
            }
            // Not the caller's token: once recorded, a closed browser must not stop it half way.
            try { return await k.DeactivateAsync(scope, target, whose, CancellationToken.None) ? Results.NoContent() : Results.NotFound(); }
            catch (Exception ex)
            {
                // The audit says released, so it must also say that it wasn't.
                logs.CreateLogger(typeof(AdminEndpoints)).LogError(ex, "Could not release {Scope} {Target}", scope, target);
                await TryAuditAsync(audit, Record(scope, target, caller.Actor, engaged: true, "release failed, still engaged: " + entry.Reason, clock, entry.Stops), logs, CancellationToken.None, backlog);
                return Results.Problem("The kill switch stores can't both be changed right now, so the switch stays engaged. Try again.", statusCode: 503);
            }
        }).RequireAuthorization(AdminAuth.OperatorPolicy);
    }

    internal static StepUpPolicy OperatorPolicy(AdminOptions o) => new() { Acr = AuthStrength.Mfa, MaxAgeSeconds = o.OperatorStepUpMaxAgeSeconds };

    /// <summary>RFC 9470: 401 with the sign-in needed, in the header and the body.</summary>
    internal static IResult StepUp(HttpContext http, StepUpChallenge c, string action = "Changing a kill switch")
    {
        http.Response.Headers.WWWAuthenticate = $"Bearer error=\"insufficient_user_authentication\", acr_values=\"{c.AcrValues}\", max_age={c.MaxAge}";
        return Results.Problem($"{action} needs a sign-in with your authenticator code from the last " +
                               $"{c.MaxAge / 60} minutes.", statusCode: 401, title: "insufficient_user_authentication",
            extensions: new Dictionary<string, object?> { ["code"] = "insufficient_user_authentication", ["acr_values"] = c.AcrValues, ["max_age"] = c.MaxAge });
    }

    /// <summary>An operator action in the decision audit chain: Deny when it stops traffic, Permit when it lets it through again.</summary>
    /// <summary>In the chain of the tenant it stops (P3.9, <see cref="KillSwitchEntry.Stops"/>): the deployment's for a global switch.</summary>
    internal static AuditRecord Record(KillSwitchScope scope, string target, string actor, bool engaged, string reason, TimeProvider clock,
        string stops = Tenancy.Default)
    {
        var args = new Dictionary<string, JsonElement>
        {
            ["scope"] = JsonSerializer.SerializeToElement(scope.ToString()), ["target"] = JsonSerializer.SerializeToElement(target),
            ["reason"] = JsonSerializer.SerializeToElement(reason)
        };
        return new AuditRecord
        {
            DecisionId = "adm_" + Guid.CreateVersion7().ToString("N"),
            Timestamp = clock.GetUtcNow(),
            Tenant = stops,
            Subject = actor,
            Tool = AuditKinds.KillSwitchTool,
            Resource = $"{scope.ToString().ToLowerInvariant()}:{target}",
            ArgumentsHash = CanonicalJson.Hash(args),
            Decision = engaged ? DecisionOutcome.Deny : DecisionOutcome.Permit,
            Reasons = [new Reason(engaged ? "KILLSWITCH.ENGAGED" : "KILLSWITCH.RELEASED", reason, "Admin")],
            Kind = AuditKinds.Admin
        };
    }

    /// <summary>Records what happened anyway. Null when it isn't stored now; then it waits in the backlog.</summary>
    internal static async Task<AuditRecord?> TryAuditAsync(IAuditSink audit, AuditRecord record, ILoggerFactory logs, CancellationToken ct, AuditBacklog? backlog = null)
    {
        try { return await audit.AppendAsync(record, ct); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            var later = backlog?.TryKeep(record, ex) == true;
            logs.CreateLogger(typeof(AdminEndpoints)).LogError(ex, "Could not audit {Action} on {Resource} (written later: {Later})", record.Reasons[0].Code, record.Resource, later);
            return null;
        }
    }
}
