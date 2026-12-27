using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using DecisionGateway.Abstractions;
using DecisionGateway.Approvals.Api.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Approvals.Api.Domain;

public sealed class ApprovalServiceOptions
{
    public const string Section = "Approvals";

    /// <summary>An agent's owners (members of its owner group) may not approve its calls.</summary>
    public bool ForbidAgentOwners { get; set; } = true;

    /// <summary>Upper bound for a tool's <c>expiresAfterMinutes</c>.</summary>
    public int MaxPendingMinutes { get; set; } = 7 * 24 * 60;

    public bool MigrateOnStartup { get; set; } = true;

    /// <summary>
    /// Approving a call to a tool of this tier or higher needs an MFA sign-in by the approver within
    /// <see cref="ApproverStepUpMaxAgeSeconds"/> (P2.3). Rejecting never does. Set above 3 to turn it off.
    /// </summary>
    public int ApproverStepUpTier { get; set; } = 3;
    public int ApproverStepUpMaxAgeSeconds { get; set; } = 600;
}

/// <summary>A refused approval operation, returned as RFC 9457 problem details.</summary>
public sealed class ApprovalException(int status, string code, string message, StepUpChallenge? challenge = null) : Exception(message)
{
    public int Status { get; } = status;
    public string Code { get; } = code;

    /// <summary>Set with 401 <c>insufficient_user_authentication</c>: how the approver must sign in again (RFC 9470).</summary>
    public StepUpChallenge? Challenge { get; } = challenge;
    public static ApprovalException NotFound(string id) => new(404, "NOT_FOUND", $"Approval '{id}' was not found.");
}

/// <summary>A signed-in person, as the approval rules see them, with how strongly (pwd or mfa) and when they signed in.</summary>
public sealed record Approver(string Actor, IReadOnlySet<string> Roles, IReadOnlySet<string> Groups, string? Acr = null, DateTimeOffset? AuthTime = null,
    string Tenant = Tenancy.Default);

public sealed record ApprovalView(
    string Id, ApprovalStatus Status, string Summary, string Subject, string[] Actors, string Agent, string? AgentOwner,
    string Tool, int RiskTier, JsonElement Arguments, string ArgumentsHash, string? Resource, JsonElement Reasons,
    string[] Approvers, string DecisionId, DateTimeOffset CreatedAt, DateTimeOffset ExpiresAt, string? DecidedBy,
    DateTimeOffset? DecidedAt, string? Note, DateTimeOffset? UsedAt, bool CanDecide, string? WhyNot, bool StepUpToApprove = false);

public sealed record CreatedApproval(string Id, ApprovalStatus Status, DateTimeOffset ExpiresAt, bool Existing);

public sealed record ChainVerification(bool Valid, long Events, long? BrokenAt, string? Error);

/// <summary>
/// The approval workflow (ADR 0003): a state machine in PostgreSQL. Confirmations (P2.3) use the same states: the user
/// answers on their device (CIBA) instead of an approver in the inbox.
/// <code>Pending ─approve─► Approved ─redeem─► Used (─release─► Approved, when the decision didn't permit the call)
///    │ reject / expire      │ expire
///    ▼                      ▼
/// Rejected | Expired     Expired</code>
/// Approvals belong to a tenant (ADR 0014): tenants may share user, agent and tool names, so every lookup names the tenant,
/// and an approver sees and decides only their own tenant's; another's is "not found".
/// Every transition appends to a hash-chained log under one advisory lock, so the chain stays linear.
/// </summary>
public sealed class ApprovalService(ApprovalsDbContext db, TimeProvider clock, GrantSigner signer, IOptions<ApprovalServiceOptions> options,
    NotificationQueue? notices = null, ICibaClient? ciba = null, ILogger<ApprovalService>? logger = null)
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() },
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };
    private const long WriteLockKey = 0x4150_5052_4f56; // "APPROV"
    private const string System = "system:approvals";

    private string _lastHash = "";
    private readonly ApprovalServiceOptions _o = options.Value;

    // ------------------------------------------------------------------ the decision service

    /// <summary>Opens a request for this exact call, or returns the one already open for it.</summary>
    public async Task<CreatedApproval> CreateAsync(ApprovalDraft d, string actor, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(d.Tenant) || string.IsNullOrWhiteSpace(d.Tool) || string.IsNullOrWhiteSpace(d.Subject) || d.Actors.Count == 0)
            throw new ApprovalException(400, "INVALID_REQUEST", "tenant, tool, subject and actors are required.");
        if (d.ArgumentsHash != CanonicalJson.Hash(d.Arguments))
            throw new ApprovalException(400, "HASH_MISMATCH", "argumentsHash does not match the arguments.");
        if (d.Kind == ApprovalKind.Confirmation) return await CreateConfirmationAsync(d, actor, ct);
        var approvers = d.Policy.Approvers.Where(a => a.StartsWith("role:") || a.StartsWith("group:")).Distinct().ToArray();
        if (approvers.Length == 0) approvers = [ApprovalPolicy.DefaultApprover];

        var created = await WriteAsync(async () =>
        {
            var now = Now();
            var open = await PendingFor(db.Approvals, d).FirstOrDefaultAsync(ct);
            if (open is not null && open.ExpiresAt > now) return new CreatedApproval(open.Id, open.Status, open.ExpiresAt, true);
            if (open is not null) Transition(open, ApprovalStatus.Expired, System, "approval.expired", null);

            var row = new ApprovalRow
            {
                Id = "apr_" + Guid.CreateVersion7().ToString("N"),
                Status = ApprovalStatus.Pending,
                Tenant = d.Tenant, DecisionId = d.DecisionId, Subject = d.Subject, Actors = [.. d.Actors], Agent = d.Agent,
                AgentOwner = d.AgentOwner, Tool = d.Tool, RiskTier = d.RiskTier,
                Arguments = JsonSerializer.Serialize(d.Arguments, Json), ArgumentsHash = d.ArgumentsHash, Resource = d.Resource,
                Reasons = JsonSerializer.Serialize(d.Reasons, Json), Summary = Summarize(d), Approvers = approvers,
                StepUpMet = d.StepUpMet, CreatedAt = now,
                ExpiresAt = now.AddMinutes(Math.Clamp(d.Policy.ExpiresAfterMinutes, 1, _o.MaxPendingMinutes))
            };
            db.Approvals.Add(row);
            AddEvent(actor, "approval.requested", row.Id, new { row.Tool, row.Agent, row.Subject, row.ArgumentsHash, row.DecisionId, row.ExpiresAt });
            return new CreatedApproval(row.Id, row.Status, row.ExpiresAt, false);
        }, ct);
        // Only after the commit, and only for a new request (a retried call doesn't email everyone again).
        if (!created.Existing)
            notices?.Enqueue(new ApprovalNotice(created.Id, d.Tenant, Summarize(d), d.Tool, d.Subject, d.Agent, d.RiskTier, approvers,
                created.ExpiresAt, d.Reasons.Select(r => r.Message).ToList()));
        return created;
    }

    /// <summary>
    /// The request still open for this exact call: in its tenant, and by the same chain of agents, since a grant fits only
    /// the chain it was given to. The same columns as the unique index <c>ux_approvals_open_call</c>.
    /// </summary>
    internal static IQueryable<ApprovalRow> PendingFor(IQueryable<ApprovalRow> rows, ApprovalDraft d)
    {
        var actors = d.Actors.ToArray();
        return rows.Where(a => a.Status == ApprovalStatus.Pending && a.Tenant == d.Tenant && a.Kind == d.Kind && a.Subject == d.Subject
            && a.Agent == d.Agent && a.Actors == actors && a.Tool == d.Tool && a.ArgumentsHash == d.ArgumentsHash);
    }

    /// <summary>
    /// Sends this exact call to the user's device (Keycloak CIBA): they confirm or decline it there, and the poller
    /// records the answer. A retried call finds the confirmation already open and sends nothing new.
    /// </summary>
    private async Task<CreatedApproval> CreateConfirmationAsync(ApprovalDraft d, string actor, CancellationToken ct)
    {
        if (ciba is not { Enabled: true })
            throw new ApprovalException(503, "CONFIRMATION_UNAVAILABLE", "Confirmations on the user's device are not set up (Approvals:Ciba).");
        if (!d.Subject.StartsWith("user:", StringComparison.Ordinal))
            throw new ApprovalException(400, "NO_USER", "Only a call made for a user can be confirmed on their device.");

        async Task<ApprovalRow?> OpenAsync() => await PendingFor(db.Approvals.AsNoTracking(), d)
            .FirstOrDefaultAsync(a => a.ExpiresAt > Now(), ct);
        if (await OpenAsync() is { } open) return new CreatedApproval(open.Id, open.Status, open.ExpiresAt, true);

        var id = "apr_" + Guid.CreateVersion7().ToString("N");
        var binding = BindingMessage(d.Tool, id);
        var started = await ciba.StartAsync(d.Subject["user:".Length..], binding, ct);
        try
        {
            return await WriteAsync(async () =>
            {
                // A stale pending confirmation for the same call would block the unique index: it has expired anyway.
                var now = Now();
                foreach (var stale in await PendingFor(db.Approvals, d).ToListAsync(ct))
                    Transition(stale, ApprovalStatus.Expired, System, "confirmation.expired", null);
                var row = new ApprovalRow
                {
                    Id = id, Kind = ApprovalKind.Confirmation, Status = ApprovalStatus.Pending,
                    Tenant = d.Tenant, DecisionId = d.DecisionId, Subject = d.Subject, Actors = [.. d.Actors], Agent = d.Agent,
                    AgentOwner = d.AgentOwner, Tool = d.Tool, RiskTier = d.RiskTier,
                    Arguments = JsonSerializer.Serialize(d.Arguments, Json), ArgumentsHash = d.ArgumentsHash, Resource = d.Resource,
                    Reasons = JsonSerializer.Serialize(d.Reasons, Json), Summary = Summarize(d), Approvers = [d.Subject],
                    StepUpMet = true, CreatedAt = now, ExpiresAt = now.AddSeconds(Math.Clamp(started.ExpiresInSeconds, 10, 3600)),
                    CibaRequestId = started.AuthReqId, BindingMessage = binding, CibaIntervalSeconds = started.IntervalSeconds,
                    CibaNextPollAt = now.AddSeconds(started.IntervalSeconds)
                };
                db.Approvals.Add(row);
                AddEvent(actor, "confirmation.requested", row.Id, new { row.Tool, row.Agent, row.Subject, row.ArgumentsHash, row.DecisionId, row.ExpiresAt, binding });
                return new CreatedApproval(row.Id, row.Status, row.ExpiresAt, false);
            }, ct);
        }
        catch (DbUpdateException)
        {
            // A concurrent retry opened it first.
            if (await OpenAsync() is { } raced) return new CreatedApproval(raced.Id, raced.Status, raced.ExpiresAt, true);
            throw;
        }
    }

    /// <summary>
    /// What the user's device shows, and the agent can tell the user to look for, e.g. <c>payments.pay-7F3A</c>. CIBA binding
    /// messages are short plain text without spaces (Keycloak: at most 50 characters).
    /// </summary>
    internal static string BindingMessage(string tool, string id)
    {
        var name = new string(tool.Where(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-').Take(40).ToArray());
        return $"{name}-{id[^4..].ToUpperInvariant()}";
    }

    /// <summary>
    /// Asks the identity provider about each confirmation that is due a poll, and records the user's answer: confirmed
    /// (by that same user) becomes Approved with a grant; declined becomes Rejected; timed out becomes Expired.
    /// </summary>
    public async Task<int> PollConfirmationsAsync(CancellationToken ct)
    {
        if (ciba is not { Enabled: true }) return 0;
        var now = Now();
        var due = await db.Approvals.AsNoTracking()
            .Where(a => a.Kind == ApprovalKind.Confirmation && a.Status == ApprovalStatus.Pending && a.ExpiresAt > now
                && a.CibaRequestId != null && (a.CibaNextPollAt == null || a.CibaNextPollAt <= now))
            .OrderBy(a => a.CibaNextPollAt).Take(50).ToListAsync(ct);
        foreach (var r in due)
        {
            CibaPoll poll;
            try { poll = await ciba.PollAsync(r.CibaRequestId!, ct); }
            catch (HttpRequestException ex)
            {
                logger?.LogWarning(ex, "Could not poll confirmation {Id}", r.Id);
                continue;
            }
            await WriteAsync(async () =>
            {
                var row = await db.Approvals.FirstAsync(a => a.Id == r.Id, ct);
                if (row.Status != ApprovalStatus.Pending) return row.Id;
                var t = Now();
                switch (poll.State)
                {
                    case CibaState.Pending:
                        row.CibaNextPollAt = t.AddSeconds(row.CibaIntervalSeconds);
                        break;
                    case CibaState.SlowDown:
                        row.CibaIntervalSeconds += 5;
                        row.CibaNextPollAt = t.AddSeconds(row.CibaIntervalSeconds);
                        break;
                    case CibaState.Confirmed when string.Equals($"user:{poll.User}", row.Subject, StringComparison.OrdinalIgnoreCase):
                        Grant(row, row.Subject, "confirmed on the user's device", t);
                        AddEvent(row.Subject, "confirmation.confirmed", row.Id, new { jti = row.GrantJti, grantExpiresAt = row.GrantExpiresAt });
                        break;
                    case CibaState.Confirmed:
                        Decline(row, poll.User is null ? "the identity provider did not say who confirmed" : $"confirmed by {poll.User}, who is not {row.Subject}", t);
                        AddEvent(System, "confirmation.refused", row.Id, new { confirmedBy = poll.User });
                        break;
                    case CibaState.Denied:
                        Decline(row, "declined on the user's device", t);
                        AddEvent(row.Subject, "confirmation.declined", row.Id, null);
                        break;
                    case CibaState.Expired:
                        Transition(row, ApprovalStatus.Expired, System, "confirmation.expired", null);
                        break;
                }
                return row.Id;
            }, ct);
        }
        return due.Count;
    }

    private void Grant(ApprovalRow row, string by, string? note, DateTimeOffset now)
    {
        row.DecidedBy = by;
        row.DecidedAt = now;
        row.Note = note;
        row.Status = ApprovalStatus.Approved;
        row.GrantJti = "grt_" + Guid.NewGuid().ToString("N");
        var grantEnd = now + signer.Lifetime;
        row.GrantExpiresAt = grantEnd < row.ExpiresAt || row.Kind == ApprovalKind.Confirmation ? grantEnd : row.ExpiresAt;
    }

    private static void Decline(ApprovalRow row, string note, DateTimeOffset now)
    {
        row.DecidedBy = row.Subject;
        row.DecidedAt = now;
        row.Note = note;
        row.Status = ApprovalStatus.Rejected;
    }

    /// <summary>The request's status for the tenant's agent and user that asked, with the grant once it is approved.</summary>
    public async Task<ApprovalStatusView?> ForRequesterAsync(string id, string tenant, string subject, string agent, CancellationToken ct)
    {
        var row = await db.Approvals.AsNoTracking().FirstOrDefaultAsync(a => a.Id == id, ct);
        if (row is null || row.Tenant != tenant || row.Subject != subject || row.Agent != agent) return null;
        var status = Effective(row);
        var grant = status == ApprovalStatus.Approved ? signer.Sign(row) : null;
        return new ApprovalStatusView(row.Id, status, status == ApprovalStatus.Approved ? row.GrantExpiresAt!.Value : row.ExpiresAt,
            row.DecidedBy, row.Note, grant);
    }

    /// <summary>Spends the grant: once, for one permitted decision, before it expires.</summary>
    public async Task<bool> RedeemAsync(string id, string jti, string decisionId, string actor, CancellationToken ct) =>
        await WriteAsync(async () =>
        {
            var now = Now();
            var row = await db.Approvals.FirstOrDefaultAsync(a => a.Id == id, ct);
            // The same decision again: its first answer got lost. Decision ids are the decision service's own, never an agent's.
            if (row is { Status: ApprovalStatus.Used } && row.GrantJti == jti && row.UsedByDecisionId == decisionId) return true;
            if (row is null || row.Status != ApprovalStatus.Approved || row.GrantJti != jti || row.GrantExpiresAt <= now)
            {
                if (row is not null)
                    AddEvent(actor, "grant.refused", id, new { decisionId, status = row.Status, reason = row.GrantJti != jti ? "unknown grant" : "not usable" });
                return false;
            }
            row.Status = ApprovalStatus.Used;
            row.UsedAt = now;
            row.UsedByDecisionId = decisionId;
            AddEvent(actor, "grant.used", id, new { decisionId, jti });
            return true;
        }, ct);

    /// <summary>
    /// Gives the grant back after a decision that spent it didn't permit the call. Only that decision can, and the grant
    /// keeps its id and expiry, so nothing is approved that wasn't before.
    /// </summary>
    public async Task<bool> ReleaseAsync(string id, string jti, string decisionId, string actor, CancellationToken ct) =>
        await WriteAsync(async () =>
        {
            var row = await db.Approvals.FirstOrDefaultAsync(a => a.Id == id, ct);
            if (row is not { Status: ApprovalStatus.Used } || row.GrantJti != jti || row.UsedByDecisionId != decisionId) return false;
            row.Status = ApprovalStatus.Approved;
            row.UsedAt = null;
            row.UsedByDecisionId = null;
            AddEvent(actor, "grant.released", id, new { decisionId, jti });
            return true;
        }, ct);

    // ------------------------------------------------------------------ approvers

    public async Task<IReadOnlyList<ApprovalView>> ListAsync(ApprovalStatus? status, Approver who, CancellationToken ct)
    {
        var q = db.Approvals.AsNoTracking().Where(a => a.Tenant == who.Tenant && a.Kind == ApprovalKind.Approval); // confirmations are the user's own
        var now = Now();
        if (status == ApprovalStatus.Pending)
            q = q.Where(a => a.Status == ApprovalStatus.Pending && a.ExpiresAt > now);
        else if (status is not null) q = q.Where(a => a.Status == status);
        var rows = await q.OrderByDescending(a => a.CreatedAt).Take(200).ToListAsync(ct);
        return rows.Select(r => View(r, who)).ToList();
    }

    public async Task<ApprovalView> GetAsync(string id, Approver who, CancellationToken ct) =>
        View(await db.Approvals.AsNoTracking().FirstOrDefaultAsync(a => a.Id == id && a.Tenant == who.Tenant, ct) ?? throw ApprovalException.NotFound(id), who);

    public Task<ApprovalView> DecideAsync(string id, bool approve, Approver who, string? note, CancellationToken ct) => WriteAsync(async () =>
    {
        var row = await db.Approvals.FirstOrDefaultAsync(a => a.Id == id && a.Tenant == who.Tenant, ct) ?? throw ApprovalException.NotFound(id);
        if (row.Kind == ApprovalKind.Confirmation)
            throw new ApprovalException(409, "USER_CONFIRMS", "Only the user can answer this confirmation, on their own device.");
        if (Effective(row) != ApprovalStatus.Pending)
            throw new ApprovalException(409, "NOT_PENDING", $"Approval '{id}' is {Effective(row)}; only a pending request can be decided.");
        if (WhyNot(row, who) is { } why) throw new ApprovalException(403, why.Code, why.Message);
        if (approve && NeedsStepUp(row, who) is { } challenge)
            throw new ApprovalException(401, "insufficient_user_authentication",
                $"Approving a tier-{row.RiskTier} call needs an MFA sign-in within the last {challenge.MaxAge / 60} minutes: sign in again, then approve.", challenge);

        var now = Now();
        row.DecidedBy = who.Actor;
        row.DecidedAt = now;
        row.Note = note;
        if (approve)
        {
            Grant(row, who.Actor, note, now);
            AddEvent(who.Actor, "approval.approved", id, new { note, jti = row.GrantJti, grantExpiresAt = row.GrantExpiresAt });
        }
        else
        {
            row.Status = ApprovalStatus.Rejected;
            AddEvent(who.Actor, "approval.rejected", id, new { note });
        }
        return id;
    }, (key, c) => GetAsync(key, who, c), ct);

    // ------------------------------------------------------------------ housekeeping

    /// <summary>Expires requests nobody decided in time and grants nobody used in time.</summary>
    public Task<int> ExpireAsync(CancellationToken ct) => WriteAsync(async () =>
    {
        var now = Now();
        var stale = await db.Approvals.Where(a =>
            (a.Status == ApprovalStatus.Pending && a.ExpiresAt <= now) ||
            (a.Status == ApprovalStatus.Approved && a.GrantExpiresAt <= now)).ToListAsync(ct);
        foreach (var row in stale)
            Transition(row, ApprovalStatus.Expired, System, row.Status == ApprovalStatus.Pending ? "approval.expired" : "grant.expired", null);
        return stale.Count;
    }, ct);

    /// <summary>
    /// The log, newest first; or, with <paramref name="ascending"/>, oldest first from just after <paramref name="after"/>
    /// (how the SIEM export reads it: writes hold one lock, so revisions commit in order). One tenant's, or all (null).
    /// </summary>
    public async Task<IReadOnlyList<EventRow>> EventsAsync(string? tenant, string? approvalId, int limit, CancellationToken ct, long? after = null, bool ascending = false)
    {
        var q = db.Events.AsNoTracking();
        if (tenant is not null) q = q.Where(e => db.Approvals.Any(a => a.Id == e.ApprovalId && a.Tenant == tenant));
        if (approvalId is not null) q = q.Where(e => e.ApprovalId == approvalId);
        if (after is not null) q = q.Where(e => e.Revision > after);
        q = ascending ? q.OrderBy(e => e.Revision) : q.OrderByDescending(e => e.Revision);
        return await q.Take(Math.Clamp(limit, 1, 1000)).ToListAsync(ct);
    }

    public async Task<ChainVerification> VerifyChainAsync(CancellationToken ct)
    {
        var prev = ""; long count = 0;
        await foreach (var e in db.Events.AsNoTracking().OrderBy(e => e.Revision).AsAsyncEnumerable().WithCancellation(ct))
        {
            count++;
            if (e.PrevHash != prev) return new(false, count, e.Revision, "prev_hash does not match the previous entry");
            if (Hash(e) != e.Hash) return new(false, count, e.Revision, "entry was modified after it was written");
            prev = e.Hash;
        }
        return new(true, count, null, null);
    }

    // ------------------------------------------------------------------ rules

    /// <summary>
    /// Separation of duties and eligibility. Nobody decides a request they are the subject of, and (by default)
    /// no member of the agent's owner group approves its calls. Approving also requires matching the tool's
    /// approvers. The same rules apply to rejecting: only an eligible approver decides a request.
    /// </summary>
    internal (string Code, string Message)? WhyNot(ApprovalRow row, Approver who)
    {
        if (string.Equals(who.Actor, row.Subject, StringComparison.OrdinalIgnoreCase))
            return ("SEPARATION_OF_DUTIES", "You are the user this call acts for; someone else must decide it.");
        if (_o.ForbidAgentOwners && row.AgentOwner is { } owner && owner.StartsWith("group:") && who.Groups.Contains(owner["group:".Length..]))
            return ("SEPARATION_OF_DUTIES", $"You own the agent {row.Agent} ({owner}); someone else must decide its calls.");
        if (!row.Approvers.Any(a => Matches(a, who)))
            return ("NOT_AN_APPROVER", $"Calls to {row.Tool} are approved by {string.Join(" or ", row.Approvers)}.");
        return null;
    }

    /// <summary>The sign-in the approver still needs before approving this request; null when they have it.</summary>
    internal StepUpChallenge? NeedsStepUp(ApprovalRow row, Approver who)
    {
        if (row.RiskTier < _o.ApproverStepUpTier) return null;
        var policy = new StepUpPolicy { Acr = AuthStrength.Mfa, MaxAgeSeconds = _o.ApproverStepUpMaxAgeSeconds };
        return AuthStrength.Meets(who.Acr, who.AuthTime, policy, clock.GetUtcNow()) ? null : new StepUpChallenge(policy.Acr, policy.MaxAgeSeconds);
    }

    private static bool Matches(string approver, Approver who) =>
        approver.StartsWith("role:") ? who.Roles.Contains(approver["role:".Length..])
        : approver.StartsWith("group:") && who.Groups.Contains(approver["group:".Length..]);

    /// <summary>Pending or Approved past their time read as Expired even before the background job catches up.</summary>
    private ApprovalStatus Effective(ApprovalRow r)
    {
        var now = clock.GetUtcNow();
        return r.Status switch
        {
            ApprovalStatus.Pending when r.ExpiresAt <= now => ApprovalStatus.Expired,
            ApprovalStatus.Approved when r.GrantExpiresAt <= now => ApprovalStatus.Expired,
            var s => s
        };
    }

    private ApprovalView View(ApprovalRow r, Approver who)
    {
        var status = Effective(r);
        var why = status == ApprovalStatus.Pending ? WhyNot(r, who) : ("NOT_PENDING", $"This request is {status}.");
        return new ApprovalView(r.Id, status, r.Summary, r.Subject, r.Actors, r.Agent, r.AgentOwner, r.Tool, r.RiskTier,
            JsonSerializer.Deserialize<JsonElement>(r.Arguments), r.ArgumentsHash, r.Resource, JsonSerializer.Deserialize<JsonElement>(r.Reasons),
            r.Approvers, r.DecisionId, r.CreatedAt, r.ExpiresAt, r.DecidedBy, r.DecidedAt, r.Note, r.UsedAt, why is null, why?.Message,
            why is null && NeedsStepUp(r, who) is not null);
    }

    /// <summary>Plain language for the approver: who wants what, with which arguments.</summary>
    internal static string Summarize(ApprovalDraft d)
    {
        // Who asked the agent to do this, when another agent did: the approver should know (P3.10).
        var asked = d.Actors.Count > 1 ? $" (asked by {string.Join(", ", d.Actors.Skip(1).Select(GatewayPrincipal.IdOf))})" : "";
        var who = d.Subject == d.Actors[0] ? d.Agent : $"{d.Agent}{asked} for {d.Subject}";
        var args = string.Join(", ", d.Arguments.OrderBy(a => a.Key, StringComparer.Ordinal).Select(a => $"{a.Key} = {Short(a.Value.GetRawText())}"));
        var text = $"{who} wants to run {d.Tool}" + (args.Length > 0 ? $": {args}" : "");
        return text.Length <= 400 ? text : text[..399] + "…";
        static string Short(string v) => v.Length <= 80 ? v : v[..79] + "…";
    }

    // ------------------------------------------------------------------ internals

    private void Transition(ApprovalRow row, ApprovalStatus to, string actor, string action, string? note)
    {
        row.Status = to;
        AddEvent(actor, action, row.Id, note is null ? null : new { note });
    }

    private Task<T> WriteAsync<T>(Func<Task<T>> write, CancellationToken ct) => WriteAsync(write, (k, _) => Task.FromResult(k), ct);

    private async Task<TResult> WriteAsync<TKey, TResult>(Func<Task<TKey>> write, Func<TKey, CancellationToken, Task<TResult>> read, CancellationToken ct)
    {
        var strategy = db.Database.CreateExecutionStrategy();
        var key = await strategy.ExecuteAsync(async () =>
        {
            db.ChangeTracker.Clear();
            await using var tx = await db.Database.BeginTransactionAsync(ct);
            await db.Database.ExecuteSqlAsync($"SELECT pg_advisory_xact_lock({WriteLockKey})", ct);
            _lastHash = await db.Events.OrderByDescending(e => e.Revision).Select(e => e.Hash).FirstOrDefaultAsync(ct) ?? "";
            var k = await write();
            await db.SaveChangesAsync(ct);
            await tx.CommitAsync(ct);
            return k;
        });
        db.ChangeTracker.Clear();
        return await read(key, ct);
    }

    private void AddEvent(string actor, string action, string approvalId, object? details)
    {
        var e = new EventRow
        {
            At = Now(), Actor = actor, Action = action, ApprovalId = approvalId,
            Details = details is null ? null : JsonSerializer.Serialize(details, Json), PrevHash = _lastHash
        };
        e.Hash = Hash(e);
        _lastHash = e.Hash;
        db.Events.Add(e);
    }

    private static string Hash(EventRow e) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\n',
        e.PrevHash, e.At.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ"), e.Actor, e.Action, e.ApprovalId, e.Details ?? ""))));

    /// <summary>UTC, truncated to the microseconds PostgreSQL stores, so hashes survive the round trip.</summary>
    private DateTimeOffset Now()
    {
        var t = clock.GetUtcNow().UtcTicks;
        return new DateTimeOffset(t - t % 10, TimeSpan.Zero);
    }
}
