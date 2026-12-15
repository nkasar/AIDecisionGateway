using DecisionGateway.Abstractions;
using Microsoft.AspNetCore.Authentication.JwtBearer;

namespace DecisionGateway.Decision.Api;

/// <summary>A page of the decision audit for export: oldest first, and where to continue.</summary>
public sealed record AuditFeedPage(IReadOnlyList<AuditRecord> Records, long Next);

/// <summary>
/// The decision audit in the order it was written (P3.6), for the SIEM export: a service token with scope
/// <c>audit.export</c>, or a person who may read the audit.
/// </summary>
public static class AuditFeedEndpoints
{
    public const string ExportPolicy = "audit.export";

    public static void AddAuditFeedPolicy(this Microsoft.AspNetCore.Authorization.AuthorizationBuilder policies) =>
        policies.AddPolicy(ExportPolicy, p => p.AddAuthenticationSchemes(JwtBearerDefaults.AuthenticationScheme, AdminAuth.UserScheme)
            .RequireAuthenticatedUser()
            .RequireAssertion(c => c.User.FindAll("scope").Any(s => s.Value.Split(' ').Contains("audit.export"))
                                   || AdminCaller.From(c.User) is { CanReadAudit: true }));

    public static void MapAuditFeedEndpoints(this WebApplication app) =>
        app.MapGet("/v1/audit/feed", async (long? after, int? limit, IAuditFeed feed, CancellationToken ct) =>
        {
            var from = Math.Max(after ?? 0, 0);
            var records = await feed.AfterAsync(from, Math.Clamp(limit ?? 200, 1, 1000), ct);
            return new AuditFeedPage(records, records.Count > 0 ? records[^1].Sequence : from);
        }).RequireAuthorization(ExportPolicy);
}
