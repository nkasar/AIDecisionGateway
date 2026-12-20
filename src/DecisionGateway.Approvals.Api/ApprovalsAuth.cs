using System.Security.Claims;
using DecisionGateway.Abstractions;
using DecisionGateway.Approvals.Api.Domain;
using Microsoft.AspNetCore.Authentication.JwtBearer;

namespace DecisionGateway.Approvals.Api;

/// <summary>
/// Two kinds of caller:
/// <list type="bullet">
/// <item><b>Approvers</b> (admin portal, scripts): Keycloak access tokens with audience <c>approvals-api</c>. Realm
/// role <c>gateway.approver</c> opens the inbox; which requests a person may decide also depends on the tool's
/// approvers and separation of duties.</item>
/// <item><b>The decision service</b>: Gateway STS tokens with audience <c>approvals</c> and scope <c>approvals.write</c>.
/// It opens requests, fetches the status for the requesting agent, and spends grants.</item>
/// </list>
/// Agents never call this service: they ask the decision service, which checks who they are.
/// </summary>
public static class ApprovalsAuth
{
    public const string UserScheme = "user", ServiceScheme = "service";
    public const string Inbox = "approvals.inbox", Service = "approvals.service", EventsRead = "approvals.events";
    public const string ApproverRole = "gateway.approver";
    /// <summary>The authentication type of identities from <see cref="UserScheme"/>, to tell people from services.</summary>
    public const string PersonType = "keycloak";

    public static IServiceCollection AddApprovalsAuth(this IServiceCollection services, IConfiguration configuration)
    {
        var users = configuration.GetSection("Approvals:Auth:Users");
        var sts = configuration.GetSection("Approvals:Auth:Services");
        services.AddAuthentication(UserScheme)
            .AddJwtBearer(UserScheme, o =>
            {
                o.MapInboundClaims = false;
                o.MetadataAddress = users["MetadataAddress"] ?? "http://localhost:8081/realms/gateway/.well-known/openid-configuration";
                o.RequireHttpsMetadata = users.GetValue("RequireHttpsMetadata", true);
                o.TokenValidationParameters.ValidIssuer = users["Issuer"] ?? "http://localhost:8081/realms/gateway";
                o.TokenValidationParameters.ValidAudience = users["Audience"] ?? "approvals-api";
                o.TokenValidationParameters.NameClaimType = "preferred_username";
                o.TokenValidationParameters.RoleClaimType = "roles";
                o.TokenValidationParameters.AuthenticationType = PersonType;
                o.TokenValidationParameters.ValidAlgorithms = ["RS256"];   // the realm's keys; nothing else, not even by accident (P3.10)
                o.TokenValidationParameters.ClockSkew = TimeSpan.FromSeconds(30);
            })
            .AddJwtBearer(ServiceScheme, o =>
            {
                o.MapInboundClaims = false;
                o.MetadataAddress = sts["MetadataAddress"] ?? "http://localhost:5100/.well-known/openid-configuration";
                o.RequireHttpsMetadata = sts.GetValue("RequireHttpsMetadata", true);
                o.TokenValidationParameters.ValidIssuer = sts["Issuer"] ?? "https://sts.decision-gateway.local";
                o.TokenValidationParameters.ValidAudience = sts["Audience"] ?? "approvals";
                o.TokenValidationParameters.ValidTypes = ["at+jwt"];
                o.TokenValidationParameters.ValidAlgorithms = ["RS256"];
                o.TokenValidationParameters.NameClaimType = "sub";
                o.TokenValidationParameters.ClockSkew = TimeSpan.FromSeconds(30);
            });

        services.AddAuthorizationBuilder()
            .AddPolicy(Inbox, p => p.AddAuthenticationSchemes(UserScheme).RequireAuthenticatedUser().RequireRole(ApproverRole))
            .AddPolicy(Service, p => p.AddAuthenticationSchemes(ServiceScheme).RequireAuthenticatedUser()
                .RequireAssertion(c => c.User.FindAll("scope").Any(s => s.Value.Split(' ').Contains("approvals.write"))))
            // The log: approvers, or a service with approvals.read (the SIEM export, P3.6), which can't decide anything.
            .AddPolicy(EventsRead, p => p.AddAuthenticationSchemes(UserScheme, ServiceScheme).RequireAuthenticatedUser()
                .RequireAssertion(c => c.User.IsInRole(ApproverRole)
                    || c.User.FindAll("scope").Any(s => s.Value.Split(' ').Contains("approvals.read"))));
        return services;
    }

    /// <summary>
    /// The signed-in person: <c>user:bob</c>, with realm roles and Keycloak groups (<c>/finance</c> → <c>finance</c>), and
    /// how strongly they signed in: <c>mfa</c> when Keycloak's <c>acr</c> or <c>amr</c> (e.g. <c>otp</c>) says so, when
    /// from <c>auth_time</c> (or the token's issue time when Keycloak sends none, as with the password grant). Their tenant
    /// is the token's <c>tid</c>; without one, the default tenant (P3.9).
    /// </summary>
    public static Approver Approver(this ClaimsPrincipal user) => new(
        user.FindFirstValue("preferred_username") is { Length: > 0 } name ? $"user:{name}" : user.FindFirstValue("sub") ?? "unknown",
        user.FindAll("roles").Select(c => c.Value).ToHashSet(StringComparer.Ordinal),
        user.FindAll("groups").Select(c => c.Value.TrimStart('/')).ToHashSet(StringComparer.Ordinal),
        AuthStrength.FromIdp(user.FindFirstValue("acr"), user.FindAll("amr").Select(c => c.Value)),
        long.TryParse(user.FindFirstValue("auth_time") ?? user.FindFirstValue("iat"), out var at) ? DateTimeOffset.FromUnixTimeSeconds(at) : null,
        user.FindFirstValue("tid") is { Length: > 0 } tid ? tid : Tenancy.Default);

    /// <summary>Whose log this caller reads: a person their own tenant's; a service (the SIEM export) every tenant's (null).</summary>
    public static string? EventsTenant(this ClaimsPrincipal user) =>
        user.Identities.Any(i => i.AuthenticationType == PersonType) ? user.Approver().Tenant : null;

    public static string ServiceActor(this ClaimsPrincipal user) => user.FindFirstValue("sub") ?? "service:unknown";
}
