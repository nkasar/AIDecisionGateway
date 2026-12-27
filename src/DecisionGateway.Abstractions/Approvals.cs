using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Security.Cryptography;

namespace DecisionGateway.Abstractions;

/// <summary>
/// Who may approve a tool call that needs a human, and for how long a request stays open. Part of the tool manifest.
/// </summary>
public sealed record ApprovalPolicy
{
    /// <summary>
    /// Who may approve: <c>role:gateway.approver</c> (a Keycloak realm role) or <c>group:finance</c> (a Keycloak
    /// group). Anyone matching one entry may approve, subject to separation of duties.
    /// </summary>
    public string[] Approvers { get; init; } = [DefaultApprover];

    /// <summary>How long a request waits for a decision before it expires.</summary>
    public int ExpiresAfterMinutes { get; init; } = 60;

    public const string DefaultApprover = "role:gateway.approver";
    public static readonly ApprovalPolicy Default = new();
}

[JsonConverter(typeof(JsonStringEnumConverter<ApprovalStatus>))]
public enum ApprovalStatus { Pending, Approved, Rejected, Expired, Cancelled, Used }

/// <summary>
/// What a request asks for. <see cref="Approval"/>: a person other than the user approves the call (approvers'
/// inbox). <see cref="Confirmation"/>: the user confirms the call on their own device (CIBA, P2.3), which stands in
/// for a fresh strong sign-in when the call needs step-up and the user isn't at the screen.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<ApprovalKind>))]
public enum ApprovalKind { Approval, Confirmation }

/// <summary>What the decision service records when a call needs approval (it creates the request).</summary>
public sealed record ApprovalDraft
{
    public required string DecisionId { get; init; }
    public required string Tenant { get; init; }
    /// <summary>The user the agent acts for, or the agent itself when autonomous.</summary>
    public required string Subject { get; init; }
    /// <summary>The agent chain, outermost first (e.g. <c>agent:invoice-assistant</c>).</summary>
    public required IReadOnlyList<string> Actors { get; init; }
    public required string Agent { get; init; }
    public string? AgentOwner { get; init; }
    public required string Tool { get; init; }
    public required int RiskTier { get; init; }
    public required Dictionary<string, JsonElement> Arguments { get; init; }
    public required string ArgumentsHash { get; init; }
    public string? Resource { get; init; }
    public required IReadOnlyList<Reason> Reasons { get; init; }
    public required ApprovalPolicy Policy { get; init; }

    public ApprovalKind Kind { get; init; } = ApprovalKind.Approval;

    /// <summary>
    /// The call met the tool's step-up policy when the request was opened (a recent MFA sign-in, or a confirmation on
    /// the user's device). The grant then carries it, so an approver taking longer than the step-up window doesn't
    /// make the user sign in again.
    /// </summary>
    public bool StepUpMet { get; init; }
}

/// <summary>What an agent sees when it asks about its own approval request.</summary>
public sealed record ApprovalStatusView(string ApprovalId, ApprovalStatus Status, DateTimeOffset ExpiresAt, string? DecidedBy, string? Note, string? Grant);

/// <summary>
/// The verified content of a signed approval grant. <paramref name="Kind"/> says what it proves: a person's approval,
/// or the user's confirmation on their device. <paramref name="StepUp"/>: the grant also satisfies step-up for the call.
/// <paramref name="Tenant"/>: whose call was approved; tenants may share user, agent and tool names (P3.10).
/// </summary>
public sealed record ApprovalGrant(string ApprovalId, string Jti, string Tenant, string Tool, string ArgumentsHash, string Subject, IReadOnlyList<string> Actors,
    DateTimeOffset ExpiresAt, ApprovalKind Kind = ApprovalKind.Approval, bool StepUp = false);

/// <summary>
/// The decision service's view of the approval service: open a request, check a grant, and spend it once.
/// </summary>
public interface IApprovalGateway
{
    /// <summary>Opens (or returns the open) request for this exact call; returns its id.</summary>
    Task<string> RequestAsync(ApprovalDraft draft, CancellationToken ct = default);

    /// <summary>Checks the signature and lifetime of a grant; null with an error when it is not valid.</summary>
    Task<(ApprovalGrant? Grant, string? Error)> VerifyAsync(string grant, CancellationToken ct = default);

    /// <summary>
    /// Marks the grant used for this decision. False when it was already used by another, revoked or expired; asking again
    /// for the same decision (the first answer got lost) is true.
    /// </summary>
    Task<bool> RedeemAsync(ApprovalGrant grant, string decisionId, CancellationToken ct = default);

    /// <summary>
    /// Makes the grant usable again after <paramref name="decisionId"/> spent it but didn't permit the call. False when that
    /// decision hadn't spent it: then nothing changes.
    /// </summary>
    Task<bool> ReleaseAsync(ApprovalGrant grant, string decisionId, CancellationToken ct = default);

    /// <summary>The request's status for the tenant's agent and user that asked (null when it is not theirs or not found).</summary>
    Task<ApprovalStatusView?> GetForRequesterAsync(string approvalId, string tenant, string subject, string agent, CancellationToken ct = default);
}

/// <summary>
/// Hash of tool arguments that does not depend on property order: objects are written with their keys sorted
/// (ordinal), recursively; values keep their JSON text. An approval is bound to this hash.
/// </summary>
public static class CanonicalJson
{
    public static string Hash(IReadOnlyDictionary<string, JsonElement> args)
    {
        using var stream = new MemoryStream();
        using (var w = new Utf8JsonWriter(stream))
        {
            w.WriteStartObject();
            foreach (var (k, v) in args.OrderBy(k => k.Key, StringComparer.Ordinal))
            {
                w.WritePropertyName(k);
                Write(w, v);
            }
            w.WriteEndObject();
        }
        return "sha256:" + Convert.ToHexStringLower(SHA256.HashData(stream.ToArray()));
    }

    private static void Write(Utf8JsonWriter w, JsonElement e)
    {
        switch (e.ValueKind)
        {
            case JsonValueKind.Object:
                w.WriteStartObject();
                foreach (var p in e.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal))
                {
                    w.WritePropertyName(p.Name);
                    Write(w, p.Value);
                }
                w.WriteEndObject();
                break;
            case JsonValueKind.Array:
                w.WriteStartArray();
                foreach (var i in e.EnumerateArray()) Write(w, i);
                w.WriteEndArray();
                break;
            default:
                e.WriteTo(w);
                break;
        }
    }
}
