using System.Text.Json;
using DecisionGateway.Abstractions;
using ModelContextProtocol.Protocol;

namespace DecisionGateway.Sdk;

/// <summary>Who enforces the gateway's decision for a tool the agent calls.</summary>
public enum GatewayEnforcement
{
    /// <summary>A gateway proxy (HTTP or MCP) decides and enforces; the agent only reads refusals.</summary>
    Proxy,

    /// <summary>
    /// No proxy in front of the tool (e.g. a function inside the agent process): the SDK asks the decision
    /// service before every call and does not run the function unless it is permitted.
    /// </summary>
    InProcess
}

/// <summary>Marks a function as gateway tool <see cref="ToolId"/> (registry id, e.g. <c>kb.search</c>).</summary>
public sealed record GatewayToolBinding(string ToolId, GatewayEnforcement Enforcement);

/// <summary>
/// What the model sees when the gateway did not run a tool call: a structured result it can explain to
/// the user, with guidance not to retry or work around the decision.
/// </summary>
public sealed record GatewayToolOutcome(
    string Status,
    string Tool,
    string Error,
    string Message,
    string Guidance,
    string? DecisionId = null,
    IReadOnlyList<Reason>? Reasons = null,
    string? ApprovalId = null,
    int? RetryAfter = null,
    [property: System.Text.Json.Serialization.JsonPropertyName("acr_values")] string? AcrValues = null,
    [property: System.Text.Json.Serialization.JsonPropertyName("max_age")] int? MaxAge = null,
    string? ConsentUrl = null)
{
    public const string PendingApproval = "pending_approval";
    public const string LimitExceeded = "limit_exceeded";
    public const string ApprovalRejected = "approval_rejected";
    public const string Denied = "denied";
    public const string StepUpRequired = "step_up_required";
    public const string StepUpDeclined = "step_up_declined";
    public const string NotExecuted = "not_executed";
    public const string ConsentRequired = "consent_required";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
    };

    public static GatewayToolOutcome From(GatewayRefusal r, string tool)
    {
        if (r.IsPendingApproval)
            return new(PendingApproval, tool, r.Error, r.Message,
                "The call was NOT executed: it is waiting for a person to approve it. Tell the user it needs approval and give the approval id. Do not retry it, split it into smaller calls, or use another tool to get the same result.",
                r.DecisionId, r.Reasons, r.ApprovalId);
        if (r.IsStepUp && r.ApprovalId is { } confirmation)
            return new(StepUpRequired, tool, r.Error, r.Message,
                $"The call was NOT executed yet: a confirmation (id {confirmation}) was sent to the user's device. Ask the user to confirm it there; the call can then be completed. Do not retry it before they have, or reach the same result another way.",
                r.DecisionId, r.Reasons, confirmation, AcrValues: r.StepUp?.AcrValues, MaxAge: r.StepUp?.MaxAge);
        if (r.IsStepUp)
            return new(StepUpRequired, tool, r.Error, r.Message,
                r.StepUp is { } s
                    ? $"The call was NOT executed: the user must sign in again with {s.AcrValues} (within {s.MaxAge / 60} minutes) first. Ask the user to sign in again, then the call may be tried again."
                    : "The call was NOT executed: the user must sign in again (step-up) first. Ask the user to re-authenticate, then the call may be tried again.",
                r.DecisionId, r.Reasons, AcrValues: r.StepUp?.AcrValues, MaxAge: r.StepUp?.MaxAge);
        if (r.IsConsentRequired)
            return new(ConsentRequired, tool, r.Error, r.Message,
                r.Consent?.Url is { } url
                    ? $"The call was NOT executed: the user has not allowed this assistant to use {tool} for them. Ask the user to allow it at {url}; once they have, the call may be tried again. Do not reach the same result another way."
                    : $"The call was NOT executed: the user has not allowed this assistant to use {tool} for them. Ask the user to allow it in the Consent Center; once they have, the call may be tried again. Do not reach the same result another way.",
                r.DecisionId, r.Reasons, ConsentUrl: r.Consent?.Url);
        if (r.IsLimit)
            return new(LimitExceeded, tool, GatewayRefusal.LimitExceeded, r.Message,
                r.IsLoop
                    ? "The call was NOT executed: the same call was repeated too often, which looks like a loop. Do not repeat it. Stop and tell the user what you were trying to do."
                    : r.RetryAfter is { } s
                        ? $"The call was NOT executed: a usage limit was reached. It may succeed after {s} seconds. Tell the user, and do not try to get around the limit with other tools."
                        : "The call was NOT executed: a usage limit was reached and waiting won't help in this run. Tell the user, and do not try to get around the limit with other tools.",
                r.DecisionId, r.Reasons, RetryAfter: r.RetryAfter);
        if (r.Error == GatewayRefusal.AccessDenied || r.Decision == DecisionOutcome.Deny)
            return new(Denied, tool, r.Error, r.Message,
                "The call was NOT executed: the gateway's policy does not allow it. Tell the user it is not allowed and why. Do not retry it or try to reach the same result another way.",
                r.DecisionId, r.Reasons);
        return new(NotExecuted, tool, r.Error, r.Message,
            "The call was NOT executed because of the reason given. Tell the user; retry only if the reason says what to change.",
            r.DecisionId, r.Reasons);
    }

    /// <summary>A person decided against the call (or nobody decided in time): it was not executed.</summary>
    public static GatewayToolOutcome NotApproved(ApprovalStatusView s, string tool, string? decisionId) => new(
        ApprovalRejected, tool, "approval_" + s.Status.ToString().ToLowerInvariant(),
        s.Status == ApprovalStatus.Rejected ? $"{s.DecidedBy} rejected the call{(s.Note is { Length: > 0 } n ? $": {n}" : ".")}" : $"The approval request is {s.Status}.",
        "The call was NOT executed and will not be. Tell the user who decided and why. Do not retry it or reach the same result another way.",
        decisionId, null, s.ApprovalId);

    /// <summary>The user declined the call on their device (or didn't answer in time): it was not executed.</summary>
    public static GatewayToolOutcome NotConfirmed(ApprovalStatusView s, string tool, string? decisionId) => new(
        StepUpDeclined, tool, "confirmation_" + s.Status.ToString().ToLowerInvariant(),
        s.Status == ApprovalStatus.Rejected ? "The user declined the call on their device." : $"The confirmation on the user's device is {s.Status}.",
        "The call was NOT executed and will not be. Tell the user it was not confirmed. Do not retry it or reach the same result another way.",
        decisionId, null, s.ApprovalId);

    public JsonElement ToJson() => JsonSerializer.SerializeToElement(this, Json);

    /// <summary>Reads an outcome back from a function result (e.g. in a chat transcript).</summary>
    public static bool TryRead(object? value, out GatewayToolOutcome outcome)
    {
        outcome = null!;
        var e = value switch
        {
            JsonElement j => j,
            GatewayToolOutcome o => o.ToJson(),
            _ => default
        };
        if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty("status", out _) || !e.TryGetProperty("guidance", out _)) return false;
        outcome = e.Deserialize<GatewayToolOutcome>(Json)!;
        return outcome is not null;
    }
}

/// <summary>
/// The shared core of the agent-framework integrations: runs one tool call with the gateway in the loop.
/// In-process tools are decided first; proxied tools run and their refusals are turned into
/// <see cref="GatewayToolOutcome"/> results. Every failure to reach the gateway means "not executed".
/// </summary>
public sealed class GatewayToolGuard(GatewayAgentClient gateway)
{
    /// <summary>
    /// Spans for agent tool calls. Listen to it (e.g. OpenTelemetry <c>AddSource("DecisionGateway.Sdk")</c>) and
    /// the trace continues through the proxy, the decision service, OpenFGA, the STS and the tool.
    /// </summary>
    public static readonly System.Diagnostics.ActivitySource ActivitySource = new("DecisionGateway.Sdk");

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private static readonly HashSet<string> InProcessObligations = ["audit.level", "downstream.token.ttl", "idempotency"];

    /// <summary>Asks the decision service about one call. Null means "go ahead"; anything else is why not.</summary>
    public async Task<GatewayToolOutcome?> CheckAsync(string toolId, IEnumerable<KeyValuePair<string, object?>> arguments, CancellationToken ct = default)
    {
        DecisionResponse decision;
        try
        {
            decision = await gateway.Decisions.DecideAsync(new DecisionRequest
            {
                Tool = toolId,
                Arguments = ToJsonArguments(arguments),
                RequestId = GatewayCall.IdempotencyKey,
                TraceId = System.Diagnostics.Activity.Current?.TraceId.ToString(),
                Approval = GatewayCall.ApprovalGrant,
                RunId = GatewayCall.RunId,
                ConfirmOnDevice = GatewayCall.ConfirmOnDevice
            }, ct);
        }
        catch (DecisionGatewayException ex)
        {
            return GatewayToolOutcome.From(new GatewayRefusal(GatewayRefusal.GatewayUnavailable, $"The decision gateway is unavailable ({ex.Message}); the call was not executed."), toolId);
        }

        if (GatewayRefusal.FromDecision(decision) is { } refusal) return GatewayToolOutcome.From(refusal, toolId);
        foreach (var o in decision.Obligations)
        {
            // The same rule as the proxies: a permit counts only if every obligation can be carried out.
            if (!InProcessObligations.Contains(o.Type))
                return GatewayToolOutcome.From(new GatewayRefusal("unsupported_obligation",
                    $"Obligation '{o.Type}' cannot be enforced in the agent process; failing closed.", decision.DecisionId, decision.Decision), toolId);
            if (o.Type == "idempotency" && GatewayCall.IdempotencyKey is null)
                return GatewayToolOutcome.From(new GatewayRefusal("idempotency_key_required",
                    "This tool has side effects and the call has no idempotency key.", decision.DecisionId, decision.Decision), toolId);
        }
        return null;
    }

    /// <summary>
    /// Runs <paramref name="invoke"/> under the gateway. <paramref name="callId"/> (e.g. the model's tool
    /// call id) becomes the idempotency key, so a retried call is recognised by tools with side effects.
    /// </summary>
    public async Task<object?> InvokeAsync(
        string toolName,
        GatewayToolBinding? binding,
        IEnumerable<KeyValuePair<string, object?>> arguments,
        string? callId,
        Func<CancellationToken, Task<object?>> invoke,
        CancellationToken ct = default)
    {
        using var key = GatewayCall.IdempotencyKey is null && !string.IsNullOrEmpty(callId)
            ? GatewayCall.WithIdempotencyKey(GatewayCall.KeyFrom(callId))
            : null;
        var tool = binding?.ToolId ?? toolName;
        using var span = ActivitySource.StartActivity("gateway.tool_call " + tool, System.Diagnostics.ActivityKind.Client);
        span?.SetTag("gateway.tool", tool);
        span?.SetTag("gateway.enforcement", (binding?.Enforcement ?? GatewayEnforcement.Proxy).ToString());

        var outcome = await RunAsync(tool, binding, arguments, invoke, ct);
        if (gateway.Options.StepUp is { } stepUp && GatewayToolOutcome.TryRead(outcome, out var weak)
            && weak.Status == GatewayToolOutcome.StepUpRequired && weak.AcrValues is { } acr && weak.MaxAge is { } maxAge)
        {
            span?.AddEvent(new("gateway.step_up.requested", tags: new() { ["gateway.acr_values"] = acr }));
            if (await stepUp(new StepUpChallenge(acr, maxAge), ct))
            {
                gateway.Tokens.Invalidate(); // the next call exchanges the user's new token
                outcome = await RunAsync(tool, binding, arguments, invoke, ct);
            }
        }
        if (gateway.Options.ConfirmOnDevice is { } confirmWait && GatewayToolOutcome.TryRead(outcome, out var stillWeak)
            && stillWeak.Status == GatewayToolOutcome.StepUpRequired)
            outcome = await ConfirmOnDeviceAsync(tool, binding, arguments, invoke, confirmWait, span, ct);
        if (gateway.Options.ApprovalWait is { } wait && GatewayToolOutcome.TryRead(outcome, out var held)
            && held.Status == GatewayToolOutcome.PendingApproval && held.ApprovalId is { } approvalId)
            outcome = await ResumeAfterApprovalAsync(tool, binding, arguments, invoke, held, approvalId, wait, span, ct);
        if (gateway.Options.LimitWait is { } limitWait && GatewayToolOutcome.TryRead(outcome, out var limited)
            && limited.Status == GatewayToolOutcome.LimitExceeded && limited.RetryAfter is { } retryAfter
            && !(limited.Reasons is [var first, ..] && first.Code.StartsWith("LOOP.", StringComparison.Ordinal))
            && TimeSpan.FromSeconds(retryAfter) <= limitWait)
        {
            span?.AddEvent(new("gateway.limit.waiting", tags: new() { ["gateway.retry_after"] = retryAfter }));
            await Task.Delay(TimeSpan.FromSeconds(retryAfter), gateway.Clock, ct);
            outcome = await RunAsync(tool, binding, arguments, invoke, ct);
        }
        if (span is not null)
        {
            var refused = GatewayToolOutcome.TryRead(outcome, out var o);
            span.SetTag("gateway.result", refused ? o.Status : "ok");
            if (refused && o.DecisionId is { } id) span.SetTag("gateway.decision_id", id);
        }
        return outcome;
    }

    /// <summary>Waits for the person's decision; once approved, runs the same call again, once, with the grant.</summary>
    private async Task<object?> ResumeAfterApprovalAsync(string tool, GatewayToolBinding? binding, IEnumerable<KeyValuePair<string, object?>> arguments,
        Func<CancellationToken, Task<object?>> invoke, GatewayToolOutcome held, string approvalId, TimeSpan wait,
        System.Diagnostics.Activity? span, CancellationToken ct)
    {
        span?.AddEvent(new("gateway.approval.waiting", tags: new() { ["gateway.approval_id"] = approvalId }));
        ApprovalStatusView? status;
        try { status = await gateway.WaitForApprovalAsync(approvalId, wait, ct); }
        catch (DecisionGatewayException) { return held.ToJson(); } // still pending as far as the agent knows
        span?.AddEvent(new("gateway.approval." + (status?.Status.ToString().ToLowerInvariant() ?? "unknown")));
        if (status is null || status.Status == ApprovalStatus.Pending) return held.ToJson();
        if (status.Status != ApprovalStatus.Approved || status.Grant is null) return GatewayToolOutcome.NotApproved(status, tool, held.DecisionId).ToJson();

        using var _ = GatewayCall.WithApprovalGrant(status.Grant);
        return await RunAsync(tool, binding, arguments, invoke, ct);
    }

    /// <summary>
    /// Sends the same call again asking for a confirmation on the user's device (CIBA), waits for their answer, and once
    /// they confirm, runs the call once more with the confirmation grant.
    /// </summary>
    private async Task<object?> ConfirmOnDeviceAsync(string tool, GatewayToolBinding? binding, IEnumerable<KeyValuePair<string, object?>> arguments,
        Func<CancellationToken, Task<object?>> invoke, TimeSpan wait, System.Diagnostics.Activity? span, CancellationToken ct)
    {
        object? asked;
        using (GatewayCall.WithConfirmOnDevice()) asked = await RunAsync(tool, binding, arguments, invoke, ct);
        if (!GatewayToolOutcome.TryRead(asked, out var sent) || sent.Status != GatewayToolOutcome.StepUpRequired || sent.ApprovalId is not { } id)
            return asked; // ran (step-up no longer needed), refused for another reason, or no confirmation could be sent
        span?.AddEvent(new("gateway.confirmation.waiting", tags: new() { ["gateway.approval_id"] = id }));
        ApprovalStatusView? status;
        try { status = await gateway.WaitForApprovalAsync(id, wait, ct); }
        catch (DecisionGatewayException) { return asked; }
        span?.AddEvent(new("gateway.confirmation." + (status?.Status.ToString().ToLowerInvariant() ?? "unknown")));
        if (status is null || status.Status == ApprovalStatus.Pending) return asked;
        if (status.Status != ApprovalStatus.Approved || status.Grant is null) return GatewayToolOutcome.NotConfirmed(status, tool, sent.DecisionId).ToJson();

        using var _ = GatewayCall.WithApprovalGrant(status.Grant);
        return await RunAsync(tool, binding, arguments, invoke, ct);
    }

    private async Task<object?> RunAsync(string tool, GatewayToolBinding? binding, IEnumerable<KeyValuePair<string, object?>> arguments,
        Func<CancellationToken, Task<object?>> invoke, CancellationToken ct)
    {
        if (binding?.Enforcement == GatewayEnforcement.InProcess && await CheckAsync(tool, arguments, ct) is { } stop)
            return stop.ToJson();

        object? result;
        try { result = await invoke(ct); }
        catch (GatewayRefusalException ex) { return GatewayToolOutcome.From(ex.Refusal, tool).ToJson(); }
        catch (DecisionGatewayException ex)
        {
            return GatewayToolOutcome.From(new GatewayRefusal(GatewayRefusal.GatewayUnavailable, $"The gateway is unavailable ({ex.Message}); the call was not executed."), tool).ToJson();
        }

        return TryGetRefusal(result, out var refusal) ? GatewayToolOutcome.From(refusal, tool).ToJson() : result;
    }

    /// <summary>A gateway refusal inside a tool result: an MCP <see cref="CallToolResult"/> (object or JSON).</summary>
    public static bool TryGetRefusal(object? result, out GatewayRefusal refusal)
    {
        refusal = null!;
        switch (result)
        {
            case CallToolResult r:
                return GatewayRefusal.TryFrom(r, out refusal);
            case JsonElement { ValueKind: JsonValueKind.Object } e
                when e.TryGetProperty("isError", out var isError) && isError.ValueKind == JsonValueKind.True
                     && e.TryGetProperty("content", out var content) && content.ValueKind == JsonValueKind.Array:
                foreach (var block in content.EnumerateArray())
                    if (block.TryGetProperty("type", out var type) && type.GetString() == "text"
                        && block.TryGetProperty("text", out var text) && GatewayRefusal.TryParse(text.GetString(), out refusal))
                        return true;
                return false;
            default:
                return false;
        }
    }

    internal static Dictionary<string, JsonElement> ToJsonArguments(IEnumerable<KeyValuePair<string, object?>> arguments) =>
        arguments.ToDictionary(kv => kv.Key, kv => kv.Value is JsonElement j ? j.Clone() : JsonSerializer.SerializeToElement(kv.Value, Json));
}
