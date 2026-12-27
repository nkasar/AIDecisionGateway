using System.Security.Claims;
using System.Text.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.Policy;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Decision.Api;

public sealed record PolicyRollbackRequest(string? Reason);

/// <summary>
/// The active policy bundle (P2.7): its status, a forced reload and an instant rollback to the previous bundle.
/// Reload and rollback need <c>gateway.operator</c> (with a recent MFA sign-in) or the STS admin scope, like the kill switch;
/// and, since every tenant's calls are decided by the one bundle, only the deployment's operators may (P3.10).
/// Every bundle change is written to the decision audit chain.
/// </summary>
public static class PolicyEndpoints
{
    public static void MapPolicyEndpoints(this WebApplication app)
    {
        var store = app.Services.GetService<PolicyStore>();
        var fleet = app.Services.GetService<PolicyFleet>();
        var group = app.MapGroup("/v1/admin/policy");
        group.MapGet("/", () => store is null
                ? Results.Ok(new { enabled = false })
                : Results.Ok(new { enabled = true, status = store.Status() }))
            .RequireAuthorization(AdminAuth.AdminReadPolicy);
        if (store is null) return;

        group.MapPost("/reload", (HttpContext http, IOptions<AdminOptions> o, TimeProvider clock) =>
        {
            var caller = AdminCaller.From(http.User);
            if (!caller.IsDeploymentOperator) return NotTheirs();
            if (caller.NeedsStepUp(AdminEndpoints.OperatorPolicy(o.Value), clock.GetUtcNow()) is { } challenge)
                return AdminEndpoints.StepUp(http, challenge, "Reloading the policy bundle");
            var outcome = store.ReloadFromSource(force: true, actor: caller.Actor);
            if (outcome.Ok) fleet?.Reloaded(caller.Actor);
            return outcome.Ok
                ? Results.Ok(new { changed = outcome.Changed, active = outcome.Active })
                : Results.Problem(outcome.Error, statusCode: 422, title: "Bundle not loaded; the active bundle stays.");
        }).RequireAuthorization(AdminAuth.OperatorPolicy);

        group.MapPost("/rollback", (PolicyRollbackRequest body, HttpContext http, IOptions<AdminOptions> o, TimeProvider clock) =>
        {
            var caller = AdminCaller.From(http.User);
            if (!caller.IsDeploymentOperator) return NotTheirs();
            if (caller.NeedsStepUp(AdminEndpoints.OperatorPolicy(o.Value), clock.GetUtcNow()) is { } challenge)
                return AdminEndpoints.StepUp(http, challenge, "Rolling back the policy bundle");
            if (string.IsNullOrWhiteSpace(body.Reason)) return Results.Problem("Say why the bundle is rolled back (reason).", statusCode: 400);
            var outcome = store.Rollback(caller.Actor, body.Reason.Trim());
            if (outcome.Ok) fleet?.RolledBack(outcome.Active!.Digest, caller.Actor, body.Reason.Trim());
            return outcome.Ok
                ? Results.Ok(new { active = outcome.Active })
                : Results.Problem(outcome.Error, statusCode: 409);
        }).RequireAuthorization(AdminAuth.OperatorPolicy);
    }

    private static IResult NotTheirs() =>
        Results.Problem("Every tenant shares this policy bundle; only the deployment's operators can change it.", statusCode: 403);

    /// <summary>Writes each bundle change to the audit chain (best effort: a reload by polling has no caller to tell).</summary>
    public static void AuditPolicyChanges(this WebApplication app)
    {
        if (app.Services.GetService<PolicyStore>() is not { } store) return;
        var audit = app.Services.GetRequiredService<IAuditSink>();
        var clock = app.Services.GetRequiredService<TimeProvider>();
        var logs = app.Services.GetRequiredService<ILoggerFactory>();
        var backlog = app.Services.GetService<DecisionGateway.Decision.Engine.AuditBacklog>();
        store.Changed += change => _ = AdminEndpoints.TryAuditAsync(audit, Record(change, clock), logs, CancellationToken.None, backlog);
    }

    internal static AuditRecord Record(PolicyChange change, TimeProvider clock)
    {
        var (code, verb) = change.Kind switch
        {
            PolicyChangeKind.Loaded => ("POLICY.BUNDLE_LOADED", "loaded"),
            PolicyChangeKind.RolledBack => ("POLICY.BUNDLE_ROLLED_BACK", "rolled back to"),
            _ => ("POLICY.BUNDLE_ACTIVATED", "activated")
        };
        var a = change.Active;
        var text = $"Policy bundle {verb} {a.Version} ({a.Digest[..19]}…, {(a.Signed ? "signed" : "unsigned")}, {a.Policies.Count} policies)" +
                   (change.Previous is { } p ? $"; previous {p.Version}" : "") +
                   (change.Reason is { } r ? $": {r}" : "");
        var args = new Dictionary<string, JsonElement>
        {
            ["version"] = JsonSerializer.SerializeToElement(a.Version),
            ["digest"] = JsonSerializer.SerializeToElement(a.Digest),
            ["previous"] = JsonSerializer.SerializeToElement(change.Previous?.Version)
        };
        return new AuditRecord
        {
            DecisionId = "adm_" + Guid.CreateVersion7().ToString("N"),
            Timestamp = clock.GetUtcNow(),
            Tenant = "*",
            Subject = change.Actor ?? "system:policy-reloader",
            Tool = AuditKinds.PolicyTool,
            Resource = "bundle:" + a.Version,
            ArgumentsHash = CanonicalJson.Hash(args),
            Decision = DecisionOutcome.Permit,
            Reasons = [new Reason(code, text, "Admin")],
            Kind = AuditKinds.Admin
        };
    }
}
