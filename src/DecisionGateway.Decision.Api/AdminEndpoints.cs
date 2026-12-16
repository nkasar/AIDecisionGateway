using System.Security.Claims;
using System.Text.Json;
using DecisionGateway.Abstractions;
using Microsoft.AspNetCore.Authentication.JwtBearer;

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

public sealed record KillSwitchRequest(KillSwitchScope Scope, string? Target, string? Reason);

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
                actor = c.Actor, roles = c.Roles.Order(StringComparer.Ordinal), canReadAudit = c.CanReadAudit, canOperate = c.CanOperate,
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
        ks.MapGet("/", async (IKillSwitch k, CancellationToken ct) => Results.Ok(await k.ListAsync(ct)))
            .RequireAuthorization(AdminAuth.AdminReadPolicy);
        ks.MapPost("/", async (KillSwitchRequest body, HttpContext http, IKillSwitch k, IAuditSink audit,
            Microsoft.Extensions.Options.IOptions<AdminOptions> o, TimeProvider clock, ILoggerFactory logs, CancellationToken ct) =>
        {
            var caller = AdminCaller.From(http.User);
            if (caller.NeedsStepUp(OperatorPolicy(o.Value), clock.GetUtcNow()) is { } challenge) return StepUp(http, challenge);
            var target = body.Scope == KillSwitchScope.Global ? "*" : body.Target?.Trim();
            if (string.IsNullOrWhiteSpace(target)) return Results.Problem("target is required unless scope is Global.", statusCode: 400);
            if (string.IsNullOrWhiteSpace(body.Reason)) return Results.Problem("Say why the switch is engaged (reason).", statusCode: 400);

            var entry = new KillSwitchEntry(body.Scope, target, body.Reason.Trim(), caller.Actor, clock.GetUtcNow());
            // Stopping traffic comes first: if the audit is down, the switch still engages, and the response says it wasn't recorded.
            await k.ActivateAsync(entry, ct);
            var recorded = await TryAuditAsync(audit, Record(entry.Scope, entry.Target, caller.Actor, engaged: true, entry.Reason, clock, caller.Tenant), logs, ct);
            return Results.Ok(new { entry.Scope, entry.Target, entry.Reason, entry.ActivatedBy, entry.ActivatedAt, auditId = recorded?.DecisionId });
        }).RequireAuthorization(AdminAuth.OperatorPolicy);
        ks.MapDelete("/{scope}/{target}", async (KillSwitchScope scope, string target, string? reason, HttpContext http, IKillSwitch k,
            IAuditSink audit, Microsoft.Extensions.Options.IOptions<AdminOptions> o, TimeProvider clock, ILoggerFactory logs, CancellationToken ct) =>
        {
            var caller = AdminCaller.From(http.User);
            if (caller.NeedsStepUp(OperatorPolicy(o.Value), clock.GetUtcNow()) is { } challenge) return StepUp(http, challenge);
            if (!(await k.ListAsync(ct)).Any(e => e.Scope == scope && e.Target == target)) return Results.NotFound();
            // Turning traffic back on must be recorded first: no audit, no release.
            var record = Record(scope, target, caller.Actor, engaged: false, string.IsNullOrWhiteSpace(reason) ? "not given" : reason.Trim(), clock, caller.Tenant);
            try { await audit.AppendAsync(record, ct); }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logs.CreateLogger(typeof(AdminEndpoints)).LogError(ex, "Could not audit releasing {Scope} {Target}", scope, target);
                return Results.Problem("The audit store is unavailable, so the switch stays engaged.", statusCode: 503);
            }
            return await k.DeactivateAsync(scope, target, ct) ? Results.NoContent() : Results.NotFound();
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
    /// <summary>In the chain of the tenant it stops (P3.9): the deployment's for a global switch, else the operator's tenant's.</summary>
    internal static AuditRecord Record(KillSwitchScope scope, string target, string actor, bool engaged, string reason, TimeProvider clock,
        string callerTenant = Tenancy.Default)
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
            Tenant = scope switch { KillSwitchScope.Global => AdminCaller.DeploymentTenant, KillSwitchScope.Tenant => target, _ => callerTenant },
            Subject = actor,
            Tool = AuditKinds.KillSwitchTool,
            Resource = $"{scope.ToString().ToLowerInvariant()}:{target}",
            ArgumentsHash = CanonicalJson.Hash(args),
            Decision = engaged ? DecisionOutcome.Deny : DecisionOutcome.Permit,
            Reasons = [new Reason(engaged ? "KILLSWITCH.ENGAGED" : "KILLSWITCH.RELEASED", reason, "Admin")],
            Kind = AuditKinds.Admin
        };
    }

    internal static async Task<AuditRecord?> TryAuditAsync(IAuditSink audit, AuditRecord record, ILoggerFactory logs, CancellationToken ct)
    {
        try { return await audit.AppendAsync(record, ct); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logs.CreateLogger(typeof(AdminEndpoints)).LogError(ex, "Could not audit {Action} on {Resource}", record.Reasons[0].Code, record.Resource);
            return null;
        }
    }
}
