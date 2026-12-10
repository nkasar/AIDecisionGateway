using System.Net;
using System.Text.Json;
using DecisionGateway.Abstractions;
using ModelContextProtocol.Protocol;

namespace DecisionGateway.Sdk;

/// <summary>
/// Why the gateway did not execute a tool call, as the gateway proxies report it:
/// <c>{ "error", "message", "decisionId", "decision", "reasons", "approvalId" }</c>.
/// </summary>
public sealed record GatewayRefusal(
    string Error,
    string Message,
    string? DecisionId = null,
    DecisionOutcome? Decision = null,
    IReadOnlyList<Reason>? Reasons = null,
    int? HttpStatus = null,
    string? ApprovalId = null,
    int? RetryAfter = null,
    StepUpChallenge? StepUp = null,
    ConsentNeeded? Consent = null)
{
    public const string ApprovalRequired = "approval_required";
    public const string StepUpRequired = "insufficient_user_authentication";
    public const string AccessDenied = "access_denied";
    public const string GatewayUnavailable = "gateway_unavailable";
    public const string LimitExceeded = "limit_exceeded";
    public const string ConsentRequired = "consent_required";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public bool IsPendingApproval => Error == ApprovalRequired || Decision == DecisionOutcome.RequireApproval;
    public bool IsStepUp => Error == StepUpRequired || Decision == DecisionOutcome.RequireStepUp;

    /// <summary>
    /// The user hasn't allowed this agent to use this tool (P2.6). Show them <see cref="ConsentNeeded.Url"/> in
    /// <see cref="Consent"/>; once they allow it, the same call can be made again.
    /// </summary>
    public bool IsConsentRequired => Error == ConsentRequired || Decision == DecisionOutcome.RequireConsent;

    /// <summary>Refused by a rate, quota, cost, run or loop limit (BUDGET.* / LOOP.*).</summary>
    public bool IsLimit => Error == LimitExceeded || (Decision == DecisionOutcome.Deny && Reasons is [var first, ..] && IsLimitCode(first.Code));

    /// <summary>A detected loop: repeating the same call won't help.</summary>
    public bool IsLoop => Reasons is [var first, ..] && first.Code.StartsWith("LOOP.", StringComparison.Ordinal);

    private static bool IsLimitCode(string code) => BudgetCodes.IsBudget(code) && code != BudgetCodes.Unavailable;

    /// <summary>Parses a gateway refusal body; anything else (including a tool's own error) is not one.</summary>
    public static bool TryParse(string? json, out GatewayRefusal refusal)
    {
        refusal = null!;
        if (string.IsNullOrWhiteSpace(json) || json.TrimStart() is not ['{', ..]) return false;
        try
        {
            using var doc = JsonDocument.Parse(json);
            return TryParse(doc.RootElement, out refusal);
        }
        catch (JsonException) { return false; }
    }

    public static bool TryParse(JsonElement e, out GatewayRefusal refusal)
    {
        refusal = null!;
        if (e.ValueKind != JsonValueKind.Object
            || !e.TryGetProperty("error", out var error) || error.ValueKind != JsonValueKind.String
            || !e.TryGetProperty("message", out var message) || message.ValueKind != JsonValueKind.String)
            return false;

        DecisionOutcome? decision = null;
        if (e.TryGetProperty("decision", out var d) && d.ValueKind == JsonValueKind.String
            && Enum.TryParse<DecisionOutcome>(d.GetString(), ignoreCase: true, out var parsed))
            decision = parsed;
        IReadOnlyList<Reason>? reasons = null;
        if (e.TryGetProperty("reasons", out var r) && r.ValueKind == JsonValueKind.Array)
            reasons = r.Deserialize<List<Reason>>(Json);

        refusal = new GatewayRefusal(
            error.GetString()!, message.GetString()!,
            e.TryGetProperty("decisionId", out var id) && id.ValueKind == JsonValueKind.String ? id.GetString() : null,
            decision, reasons,
            ApprovalId: e.TryGetProperty("approvalId", out var a) && a.ValueKind == JsonValueKind.String ? a.GetString() : null,
            RetryAfter: e.TryGetProperty("retryAfter", out var ra) && ra.ValueKind == JsonValueKind.Number && ra.TryGetInt32(out var secs) ? secs : null,
            StepUp: e.TryGetProperty("acr_values", out var acr) && acr.ValueKind == JsonValueKind.String
                    && e.TryGetProperty("max_age", out var age) && age.ValueKind == JsonValueKind.Number && age.TryGetInt32(out var maxAge)
                ? new StepUpChallenge(acr.GetString()!, maxAge) : null,
            Consent: e.TryGetProperty("consent", out var c) && c.ValueKind == JsonValueKind.Object ? ConsentOf(c) : null);
        return true;
    }

    private static ConsentNeeded? ConsentOf(JsonElement c)
    {
        string? Str(string name) => c.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        return Str("agent") is { } agent && Str("tool") is { } tool ? new ConsentNeeded(Str("user") ?? "", agent, tool, Str("task"), Str("url")) : null;
    }

    /// <summary>A refusal for a non-permit decision the agent got from the decision service itself.</summary>
    public static GatewayRefusal? FromDecision(DecisionResponse d) => d.Decision switch
    {
        DecisionOutcome.Permit or DecisionOutcome.PermitWithObligations => null,
        DecisionOutcome.RequireApproval => new(ApprovalRequired, "This call needs human approval; it was not executed.", d.DecisionId, d.Decision, d.Reasons, ApprovalId: d.ApprovalId),
        DecisionOutcome.RequireStepUp => new(StepUpRequired, d.Reasons.FirstOrDefault(r => r.Code == "STEPUP.REQUIRED")?.Message ?? "The user must sign in again before this call.",
            d.DecisionId, d.Decision, d.Reasons, ApprovalId: d.ApprovalId, StepUp: d.StepUp),
        DecisionOutcome.RequireConsent => new(ConsentRequired, d.Reasons.FirstOrDefault(r => r.Code == "CONSENT.REQUIRED")?.Message
            ?? "The user has not allowed this agent to use this tool for them.", d.DecisionId, d.Decision, d.Reasons, Consent: d.Consent),
        _ when d.Reasons is [var first, ..] && IsLimitCode(first.Code) => new(LimitExceeded, first.Message, d.DecisionId, d.Decision, d.Reasons, RetryAfter: d.RetryAfterSeconds),
        _ => new(AccessDenied, d.Reasons.FirstOrDefault()?.Message ?? "Denied.", d.DecisionId, d.Decision, d.Reasons)
    };

    /// <summary>
    /// The refusal in an MCP tool result from the gateway MCP proxy (it reports refusals as
    /// <c>isError</c> results whose text is the refusal JSON). A tool's own errors are not refusals.
    /// </summary>
    public static bool TryFrom(CallToolResult result, out GatewayRefusal refusal)
    {
        refusal = null!;
        return result.IsError == true
               && result.Content.OfType<TextContentBlock>().FirstOrDefault() is { } text
               && TryParse(text.Text, out refusal);
    }
}

/// <summary>Thrown by SDK helpers when the gateway refused a tool call. Nothing was executed.</summary>
public sealed class GatewayRefusalException(GatewayRefusal refusal) : Exception(refusal.Message)
{
    public GatewayRefusal Refusal { get; } = refusal;
}

public static class GatewayHttpResponseExtensions
{
    /// <summary>
    /// Reads a tool's JSON answer from the gateway proxy. A gateway refusal (403 deny, 202 approval,
    /// 401 step-up, 428 missing idempotency key, 429 over a limit, 503 gateway down...) throws <see cref="GatewayRefusalException"/>;
    /// any other failure throws <see cref="HttpRequestException"/>.
    /// </summary>
    public static async Task<JsonElement> ReadToolResultAsync(this HttpResponseMessage response, CancellationToken ct = default)
    {
        var body = await response.Content.ReadAsStringAsync(ct);
        // 202 is a refusal too: the call waits for approval and was not executed.
        var refused = !response.IsSuccessStatusCode || response.StatusCode == HttpStatusCode.Accepted;
        if (refused && GatewayRefusal.TryParse(body, out var refusal))
            throw new GatewayRefusalException(refusal with { HttpStatus = (int)response.StatusCode });
        if (!response.IsSuccessStatusCode)
            throw new HttpRequestException($"The tool answered {(int)response.StatusCode}.", null, response.StatusCode);
        if (string.IsNullOrWhiteSpace(body)) return JsonSerializer.SerializeToElement(new { status = (int)response.StatusCode });
        using var doc = JsonDocument.Parse(body);
        return doc.RootElement.Clone();
    }
}
