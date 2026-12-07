using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;

namespace DecisionGateway.Sdk.AspNetCore;

public sealed class GatewayToolOptions
{
    public const string Section = "Gateway:Tool";

    /// <summary>This tool's audience, e.g. <c>tool:invoices-api</c>. Tokens for any other audience are refused.</summary>
    public string Audience { get; set; } = "";
    public string Issuer { get; set; } = "https://sts.decision-gateway.local";
    public string MetadataAddress { get; set; } = "http://localhost:5100/.well-known/openid-configuration";
    public bool RequireHttpsMetadata { get; set; } = true;
}

/// <summary>Who is calling a tool, read from a validated gateway tool token.</summary>
public sealed record ToolCaller(string Subject, IReadOnlyList<string> Actors, string DecisionId, string? TaskId, IReadOnlySet<string> Scopes)
{
    public bool HasScope(string scope) => Scopes.Contains(scope);

    public static ToolCaller? From(ClaimsPrincipal user)
    {
        var sub = user.FindFirst("sub")?.Value;
        var decision = user.FindFirst("decision_id")?.Value;
        if (sub is null || decision is null) return null;
        var scopes = user.FindAll("scope").SelectMany(s => s.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries)).ToHashSet();
        return new ToolCaller(sub, ParseActorChain(user.FindFirst("act")?.Value), decision, user.FindFirst("task_id")?.Value, scopes);
    }

    /// <summary>Nested <c>act</c> claim to a list, current actor first.</summary>
    public static IReadOnlyList<string> ParseActorChain(string? actJson)
    {
        var chain = new List<string>();
        if (string.IsNullOrEmpty(actJson)) return chain;
        using var doc = JsonDocument.Parse(actJson);
        var e = doc.RootElement;
        while (e.ValueKind == JsonValueKind.Object && chain.Count < 10)
        {
            if (e.TryGetProperty("sub", out var s) && s.GetString() is { } v) chain.Add(v);
            if (!e.TryGetProperty("act", out e)) break;
        }
        return chain;
    }
}

public static class GatewayToolExtensions
{
    public const string Policy = "gateway-tool";

    /// <summary>
    /// Any valid token for this tool's audience, including the gateway's discovery token. For endpoints such as
    /// an MCP server where listing tools needs no decision but every tool call must check <see cref="Caller"/>.
    /// </summary>
    public const string TransportPolicy = "gateway-tool-transport";

    /// <summary>
    /// Accept only gateway tool tokens: issued by the Gateway STS, for this tool's audience, typed <c>at+jwt</c>,
    /// carrying a <c>decision_id</c>. User tokens, agent gateway tokens and other tools' tokens are all refused.
    /// </summary>
    public static IServiceCollection AddGatewayToolAuthentication(this IServiceCollection services, IConfiguration configuration)
    {
        var o = configuration.GetSection(GatewayToolOptions.Section).Get<GatewayToolOptions>() ?? new GatewayToolOptions();
        if (string.IsNullOrWhiteSpace(o.Audience))
            throw new InvalidOperationException($"{GatewayToolOptions.Section}:Audience must be set.");

        services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(j =>
        {
            j.MapInboundClaims = false;
            j.MetadataAddress = o.MetadataAddress;
            j.RequireHttpsMetadata = o.RequireHttpsMetadata;
            j.TokenValidationParameters = new TokenValidationParameters
            {
                ValidIssuer = o.Issuer,
                ValidAudience = o.Audience,
                ValidTypes = ["at+jwt"],
                ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
                ClockSkew = TimeSpan.FromSeconds(10),
                NameClaimType = "sub"
            };
        });
        services.AddAuthorizationBuilder()
            .AddPolicy(Policy, p => p.RequireAuthenticatedUser().RequireClaim("decision_id"))
            .AddPolicy(TransportPolicy, p => p.RequireAuthenticatedUser());
        return services;
    }

    public static TBuilder RequireGatewayTool<TBuilder>(this TBuilder builder) where TBuilder : IEndpointConventionBuilder =>
        builder.RequireAuthorization(Policy);

    public static TBuilder RequireGatewayToolTransport<TBuilder>(this TBuilder builder) where TBuilder : IEndpointConventionBuilder =>
        builder.RequireAuthorization(TransportPolicy);

    /// <summary>The caller of a tool call, or null when the token carries no decision (e.g. a discovery token).</summary>
    public static ToolCaller? TryCaller(this HttpContext? http) => http is null ? null : ToolCaller.From(http.User);

    public static ToolCaller Caller(this HttpContext http) =>
        ToolCaller.From(http.User) ?? throw new InvalidOperationException("No gateway tool token on this request.");
}
