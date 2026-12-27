using System.Security.Claims;
using DecisionGateway.Abstractions;
using DecisionGateway.Approvals.Api.Data;
using DecisionGateway.Approvals.Api.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Approvals.Api;

public sealed record NoteBody(string? Note);
public sealed record RedeemBody(string Jti, string DecisionId);

public static class ApprovalEndpoints
{
    public static void MapApprovalEndpoints(this IEndpointRouteBuilder app)
    {
        // Public keys the decision service verifies grants with.
        app.MapGet("/.well-known/jwks.json", (GrantSigner signer) => Results.Ok(signer.Jwks())).AllowAnonymous();

        var v1 = app.MapGroup("/v1/approvals");

        // ---- The decision service ----
        v1.MapPost("/", async (ApprovalDraft draft, ClaimsPrincipal user, ApprovalService s, CancellationToken ct) =>
        {
            var created = await s.CreateAsync(draft, user.ServiceActor(), ct);
            return created.Existing ? Results.Ok(created) : Results.Created($"/v1/approvals/{created.Id}", created);
        }).RequireAuthorization(ApprovalsAuth.Service);
        v1.MapGet("/{id}/requester", async (string id, string tenant, string subject, string agent, ApprovalService s, CancellationToken ct) =>
            await s.ForRequesterAsync(id, tenant, subject, agent, ct) is { } view ? Results.Ok(view) : Results.NotFound())
            .RequireAuthorization(ApprovalsAuth.Service);
        v1.MapPost("/{id}:redeem", async (string id, RedeemBody body, ClaimsPrincipal user, ApprovalService s, CancellationToken ct) =>
            await s.RedeemAsync(id, body.Jti, body.DecisionId, user.ServiceActor(), ct)
                ? Results.Ok(new { redeemed = true })
                : Results.Problem("The grant was already used, or is no longer valid.", statusCode: 409, title: "GRANT_NOT_USABLE"))
            .RequireAuthorization(ApprovalsAuth.Service);
        v1.MapPost("/{id}:release", async (string id, RedeemBody body, ClaimsPrincipal user, ApprovalService s, CancellationToken ct) =>
            Results.Ok(new { released = await s.ReleaseAsync(id, body.Jti, body.DecisionId, user.ServiceActor(), ct) }))
            .RequireAuthorization(ApprovalsAuth.Service);

        // ---- Approvers ----
        v1.MapGet("/", (ApprovalStatus? status, ClaimsPrincipal user, ApprovalService s, CancellationToken ct) =>
            s.ListAsync(status, user.Approver(), ct)).RequireAuthorization(ApprovalsAuth.Inbox);
        v1.MapGet("/{id}", (string id, ClaimsPrincipal user, ApprovalService s, CancellationToken ct) =>
            s.GetAsync(id, user.Approver(), ct)).RequireAuthorization(ApprovalsAuth.Inbox);
        v1.MapPost("/{id}:approve", (string id, NoteBody? body, ClaimsPrincipal user, ApprovalService s, CancellationToken ct) =>
            s.DecideAsync(id, true, user.Approver(), body?.Note, ct)).RequireAuthorization(ApprovalsAuth.Inbox);
        v1.MapPost("/{id}:reject", (string id, NoteBody? body, ClaimsPrincipal user, ApprovalService s, CancellationToken ct) =>
            s.DecideAsync(id, false, user.Approver(), body?.Note, ct)).RequireAuthorization(ApprovalsAuth.Inbox);

        app.MapGet("/v1/events", (string? approvalId, int? limit, long? after, string? order, ClaimsPrincipal user, ApprovalService s, CancellationToken ct) =>
                s.EventsAsync(user.EventsTenant(), approvalId, limit ?? 100, ct, after, string.Equals(order, "asc", StringComparison.OrdinalIgnoreCase)))
            .RequireAuthorization(ApprovalsAuth.EventsRead);
        app.MapGet("/v1/events:verify", (ApprovalService s, CancellationToken ct) => s.VerifyChainAsync(ct))
            .RequireAuthorization(ApprovalsAuth.Inbox);
        app.MapGet("/v1/me", (ClaimsPrincipal user) => user.Approver()).RequireAuthorization(ApprovalsAuth.Inbox);
    }

    public static void UseApprovalProblems(this IApplicationBuilder app) => app.Use(async (http, next) =>
    {
        try { await next(http); }
        catch (ApprovalException e) when (!http.Response.HasStarted)
        {
            var extensions = new Dictionary<string, object?> { ["code"] = e.Code };
            if (e.Challenge is { } c)
            {
                // RFC 9470: say which sign-in is needed, in the header and the body.
                extensions["acr_values"] = c.AcrValues;
                extensions["max_age"] = c.MaxAge;
                http.Response.Headers.WWWAuthenticate = $"Bearer error=\"insufficient_user_authentication\", acr_values=\"{c.AcrValues}\", max_age={c.MaxAge}";
            }
            await Results.Problem(e.Message, statusCode: e.Status, title: e.Code, extensions: extensions).ExecuteAsync(http);
        }
    });
}

/// <summary>Every 30 seconds: expire requests and grants whose time is up (reads already treat them as expired).</summary>
public sealed class ExpiryService(IServiceScopeFactory scopes, ILogger<ExpiryService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
        do
        {
            try
            {
                using var scope = scopes.CreateScope();
                var n = await scope.ServiceProvider.GetRequiredService<ApprovalService>().ExpireAsync(stoppingToken);
                if (n > 0) logger.LogInformation("Expired {Count} approval request(s) or grant(s)", n);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "Approval expiry run failed; retrying");
            }
        } while (await timer.WaitForNextTickAsync(stoppingToken));
    }
}

public static class ApprovalsStartup
{
    public static async Task MigrateAsync(IServiceProvider services, ILogger logger, CancellationToken ct)
    {
        using var scope = services.CreateScope();
        if (!scope.ServiceProvider.GetRequiredService<IOptions<ApprovalServiceOptions>>().Value.MigrateOnStartup) return;
        var db = scope.ServiceProvider.GetRequiredService<ApprovalsDbContext>();
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                await db.Database.MigrateAsync(ct); // creates approvaldb if it does not exist
                return;
            }
            catch (Exception ex) when (attempt < 10 && ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "Database not ready (attempt {Attempt}); retrying", attempt);
                await Task.Delay(TimeSpan.FromSeconds(3), ct);
            }
        }
    }
}
