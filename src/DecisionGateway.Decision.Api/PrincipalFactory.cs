using System.Security.Claims;
using System.Text.Json;
using DecisionGateway.Abstractions;

namespace DecisionGateway.Decision.Api;

/// <summary>Builds a <see cref="GatewayPrincipal"/> from a validated access token's claims.</summary>
public static class PrincipalFactory
{
    public static GatewayPrincipal? FromClaims(ClaimsPrincipal user)
    {
        var sub = user.FindFirstValue("sub");
        if (string.IsNullOrWhiteSpace(sub) || !(sub.StartsWith("user:") || sub.StartsWith("agent:"))) return null;

        var scopes = user.FindAll("scope")
            .SelectMany(c => c.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            .ToHashSet(StringComparer.Ordinal);

        // P3.10: a chain too long to read whole is refused. Cut short, it would hide the agents that started it.
        if (ParseActorChain(user.FindFirstValue("act")) is not { Count: <= GatewayPrincipal.MaxActors } actors) return null;

        return new GatewayPrincipal(
            Subject: sub,
            Actors: actors,
            TenantId: TenantOf(user),
            Scopes: scopes,
            TaskId: user.FindFirstValue("task_id"),
            Groups: GroupsOf(user),
            Acr: user.FindFirstValue("acr") is AuthStrength.Mfa or AuthStrength.Password ? user.FindFirstValue("acr") : null,
            AuthTime: long.TryParse(user.FindFirstValue("auth_time"), out var at) ? DateTimeOffset.FromUnixTimeSeconds(at) : null,
            IssuedAt: long.TryParse(user.FindFirstValue("iat"), out var iat) ? DateTimeOffset.FromUnixTimeSeconds(iat) : null,
            DpopThumbprint: ThumbprintOf(user.FindFirstValue("cnf")));
    }

    /// <summary>
    /// The token's tenant (<c>tid</c>, P3.9), never the request's. Gateway STS tokens always carry one; Keycloak tokens
    /// of people (admins) without one are the default tenant's.
    /// </summary>
    public static string TenantOf(ClaimsPrincipal user) => user.FindFirstValue("tid") is { Length: > 0 } tid ? tid : Tenancy.Default;

    /// <summary>The <c>cnf.jkt</c> of a DPoP-bound token (RFC 9449), from the <c>cnf</c> claim's JSON.</summary>
    public static string? ThumbprintOf(string? cnf)
    {
        if (string.IsNullOrWhiteSpace(cnf)) return null;
        try
        {
            using var doc = JsonDocument.Parse(cnf);
            return doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("jkt", out var jkt)
                   && jkt.ValueKind == JsonValueKind.String ? jkt.GetString() : null;
        }
        catch (JsonException) { return null; }
    }

    /// <summary>
    /// The <c>groups</c> claim (one claim per value). Names become FGA object ids, so anything that could
    /// smuggle FGA syntax is dropped. Beyond <see cref="GatewayPrincipal.MaxGroups"/> only the first (ordinal order)
    /// are used: dropping a membership can only remove access, never add it.
    /// </summary>
    public static IReadOnlyList<string> GroupsOf(ClaimsPrincipal user)
    {
        var groups = user.FindAll("groups").Select(c => c.Value)
            .Where(g => g.Length is > 0 and <= 128 && g.All(ch => char.IsAsciiLetterOrDigit(ch) || ch is '-' or '_' or '.'))
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal)
            .Take(GatewayPrincipal.MaxGroups)
            .ToList();
        return groups;
    }

    /// <summary>
    /// RFC 8693 <c>act</c>: {"sub":"agent:b","act":{"sub":"agent:a"}} becomes [agent:b, agent:a]. Reads one more than
    /// <see cref="GatewayPrincipal.MaxActors"/>, so the caller can tell a chain that is too long.
    /// </summary>
    public static IReadOnlyList<string> ParseActorChain(string? actJson)
    {
        if (string.IsNullOrWhiteSpace(actJson)) return [];
        var chain = new List<string>();
        using var doc = JsonDocument.Parse(actJson);
        var node = doc.RootElement;
        while (node.ValueKind == JsonValueKind.Object && chain.Count <= GatewayPrincipal.MaxActors)
        {
            if (node.TryGetProperty("sub", out var s) && s.GetString() is { } id) chain.Add(id);
            if (!node.TryGetProperty("act", out node)) break;
        }
        return chain;
    }
}
