using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;

namespace DecisionGateway.Registry.Api;

/// <summary>
/// Two kinds of caller:
/// <list type="bullet">
/// <item><b>People</b> (admin UI, scripts): Keycloak access tokens with audience <c>registry-api</c> and realm roles
/// <c>registry.viewer</c>, <c>registry.editor</c> (propose changes, request access) and <c>registry.approver</c>
/// (approve, suspend, retire, decide access requests, apply manifests).</item>
/// <item><b>Gateway services</b> (decision service, proxies, STS): Gateway STS tokens with audience <c>registry</c>
/// and scope <c>registry.read</c>. They can only read.</item>
/// </list>
/// </summary>
public static partial class RegistryAuth
{
    public const string UserScheme = "user", ServiceScheme = "service";
    public const string Read = "registry.read", Edit = "registry.edit", Approve = "registry.approve";
    public const string ViewerRole = "registry.viewer", EditorRole = "registry.editor", ApproverRole = "registry.approver";

    public static IServiceCollection AddRegistryAuth(this IServiceCollection services, IConfiguration configuration)
    {
        var users = configuration.GetSection("Registry:Auth:Users");
        var sts = configuration.GetSection("Registry:Auth:Services");
        services.AddAuthentication(UserScheme)
            .AddJwtBearer(UserScheme, o =>
            {
                o.MapInboundClaims = false;
                o.MetadataAddress = users["MetadataAddress"] ?? "http://localhost:8081/realms/gateway/.well-known/openid-configuration";
                o.RequireHttpsMetadata = users.GetValue("RequireHttpsMetadata", true);
                o.TokenValidationParameters.ValidIssuer = users["Issuer"] ?? "http://localhost:8081/realms/gateway";
                o.TokenValidationParameters.ValidAudience = users["Audience"] ?? "registry-api";
                o.TokenValidationParameters.NameClaimType = "preferred_username";
                o.TokenValidationParameters.RoleClaimType = "roles";
                o.TokenValidationParameters.ValidAlgorithms = ["RS256"];   // the realm's keys; nothing else, not even by accident (P3.10)
                o.TokenValidationParameters.ClockSkew = TimeSpan.FromSeconds(30);
            })
            .AddJwtBearer(ServiceScheme, o =>
            {
                o.MapInboundClaims = false;
                o.MetadataAddress = sts["MetadataAddress"] ?? "http://localhost:5100/.well-known/openid-configuration";
                o.RequireHttpsMetadata = sts.GetValue("RequireHttpsMetadata", true);
                o.TokenValidationParameters.ValidIssuer = sts["Issuer"] ?? "https://sts.decision-gateway.local";
                o.TokenValidationParameters.ValidAudience = sts["Audience"] ?? "registry";
                o.TokenValidationParameters.ValidTypes = ["at+jwt"];
                o.TokenValidationParameters.ValidAlgorithms = ["RS256"];
                o.TokenValidationParameters.NameClaimType = "sub";
                o.TokenValidationParameters.ClockSkew = TimeSpan.FromSeconds(30);
            });

        services.AddAuthorizationBuilder()
            .AddPolicy(Read, p => p.AddAuthenticationSchemes(UserScheme, ServiceScheme).RequireAuthenticatedUser()
                .RequireAssertion(c => IsUser(c.User, ViewerRole, EditorRole, ApproverRole) || HasScope(c.User, "registry.read")))
            .AddPolicy(Edit, p => p.AddAuthenticationSchemes(UserScheme).RequireAuthenticatedUser().RequireRole(EditorRole))
            .AddPolicy(Approve, p => p.AddAuthenticationSchemes(UserScheme).RequireAuthenticatedUser().RequireRole(ApproverRole));
        return services;
    }

    // Roles come only from Keycloak tokens (the STS issues none), so a role means a signed-in person.
    private static bool IsUser(ClaimsPrincipal user, params string[] roles) => roles.Any(user.IsInRole);

    private static bool HasScope(ClaimsPrincipal user, string scope) =>
        user.FindAll("scope").Any(s => s.Value.Split(' ').Contains(scope));

    /// <summary>
    /// The caller's tenant (P3.9): the token's <c>tid</c> claim, or the default tenant for tokens without one (people
    /// signed in before tenants were configured in Keycloak). Never taken from the request.
    /// </summary>
    public static string Tenant(this ClaimsPrincipal user)
    {
        var tid = user.FindFirstValue("tid");
        if (string.IsNullOrEmpty(tid)) return DecisionGateway.Abstractions.Tenancy.Default;
        return TenantPattern().IsMatch(tid) ? tid : throw new Domain.RegistryException(403, "INVALID_TENANT", "The token's tenant is not valid.");
    }

    /// <summary>A person (Keycloak token with registry roles), as opposed to a gateway service.</summary>
    public static bool IsPerson(this ClaimsPrincipal user) => user.FindAll("roles").Any(r => r.Value.StartsWith("registry.", StringComparison.Ordinal));

    [System.Text.RegularExpressions.GeneratedRegex("^[a-z0-9][a-z0-9-]{1,62}$")]
    private static partial System.Text.RegularExpressions.Regex TenantPattern();

    /// <summary>Who to record in versions and the change log: <c>user:alice</c>, or the service's subject.</summary>
    public static string Actor(this ClaimsPrincipal user) =>
        user.FindFirstValue("preferred_username") is { Length: > 0 } name ? $"user:{name}"
        : user.FindFirstValue("sub") ?? "unknown";
}
