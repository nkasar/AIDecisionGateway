using System.Text.Json;
using System.Text.Json.Serialization;

namespace DecisionGateway.Abstractions;

[JsonConverter(typeof(JsonStringEnumConverter<DecisionOutcome>))]
public enum DecisionOutcome
{
    Permit,
    PermitWithObligations,
    RequireApproval,
    RequireStepUp,
    Deny,
    /// <summary>The user has not allowed this agent to use this tool for them (or the consent ended); see <see cref="DecisionResponse.Consent"/>.</summary>
    RequireConsent
}

/// <summary>Machine-readable reason with a human-readable message.</summary>
public sealed record Reason(string Code, string Message, string? Source = null);

/// <summary>Something the enforcement point must do when it acts on a decision.</summary>
public sealed record Obligation(string Type, string? Value = null);

/// <summary>
/// What a caller asks the decision service. The *who* (subject and actor chain) never comes
/// from this body: it is taken from the validated access token.
/// </summary>
public sealed record DecisionRequest
{
    /// <summary>Tool id from the tool registry, e.g. <c>payments.pay</c>.</summary>
    public required string Tool { get; init; }

    /// <summary>Tool arguments exactly as the agent intends to send them.</summary>
    public Dictionary<string, JsonElement> Arguments { get; init; } = new();

    public string? RequestId { get; init; }
    public string? TraceId { get; init; }

    /// <summary>
    /// A signed approval grant for exactly this call, from the approval service. It satisfies a RequireApproval
    /// outcome for these arguments once; it never overrides a deny.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Approval { get; init; }

    /// <summary>
    /// If this call needs step-up, ask the user to confirm it on their device (CIBA) instead of signing in again: the
    /// response is RequireStepUp with the <see cref="DecisionResponse.ApprovalId"/> of the confirmation, and once the user
    /// confirms, its grant (sent as <see cref="Approval"/>) satisfies step-up for exactly this call.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool ConfirmOnDevice { get; init; }

    /// <summary>
    /// The agent run this call belongs to, for per-run limits (calls, cost, wall-clock time). Defaults to the token's
    /// <c>task_id</c>. Chosen by the agent, so it bounds runaway runs, not a determined caller: agent-wide limits do that.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RunId { get; init; }
}

public sealed record StageTrace(string Stage, string Result, double DurationMs, string? Detail = null);

public sealed record DecisionResponse
{
    public required string DecisionId { get; init; }
    public required DecisionOutcome Decision { get; init; }
    public IReadOnlyList<Reason> Reasons { get; init; } = [];
    public IReadOnlyList<Obligation> Obligations { get; init; } = [];
    public IReadOnlyList<StageTrace> Stages { get; init; } = [];
    public double DurationMs { get; init; }
    public string? Resource { get; init; }

    /// <summary>
    /// Set when the tool or agent is in shadow mode and the real outcome was not a permit: the caller
    /// gets <see cref="Decision"/> = Permit and this holds what enforcement would have returned.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DecisionOutcome? ShadowDecision { get; init; }

    /// <summary>
    /// Set with <see cref="DecisionOutcome.RequireApproval"/>: the approval request opened for this call; with
    /// <see cref="DecisionOutcome.RequireStepUp"/> and <see cref="DecisionRequest.ConfirmOnDevice"/>: the confirmation sent to the user's device.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ApprovalId { get; init; }

    /// <summary>Set with <see cref="DecisionOutcome.RequireStepUp"/>: how the user must sign in again (RFC 9470).</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public StepUpChallenge? StepUp { get; init; }

    /// <summary>Set with <see cref="DecisionOutcome.RequireConsent"/>: what the user must allow, and where.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ConsentNeeded? Consent { get; init; }

    /// <summary>Set with a BUDGET.* or LOOP.* deny when waiting helps: seconds until the call could succeed.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? RetryAfterSeconds { get; init; }
}
