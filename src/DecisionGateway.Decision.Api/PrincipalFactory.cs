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

        return new GatewayPrincipal(
            Subject: sub,
            Actors: ParseActorChain(user.FindFirstValue("act")),
            TenantId: user.FindFirstValue("tid") ?? "default",
            Scopes: scopes,
            TaskId: user.FindFirstValue("task_id"));
    }

    /// <summary>RFC 8693 <c>act</c>: {"sub":"agent:b","act":{"sub":"agent:a"}} becomes [agent:b, agent:a].</summary>
    public static IReadOnlyList<string> ParseActorChain(string? actJson)
    {
        if (string.IsNullOrWhiteSpace(actJson)) return [];
        var chain = new List<string>();
        using var doc = JsonDocument.Parse(actJson);
        var node = doc.RootElement;
        while (node.ValueKind == JsonValueKind.Object && chain.Count < 10)
        {
            if (node.TryGetProperty("sub", out var s) && s.GetString() is { } id) chain.Add(id);
            if (!node.TryGetProperty("act", out node)) break;
        }
        return chain;
    }
}
