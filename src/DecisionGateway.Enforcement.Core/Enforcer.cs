using System.Text.Json;
using System.Text.RegularExpressions;
using DecisionGateway.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Enforcement.Core;

/// <summary>What the enforcement point must do before forwarding a permitted call, and with its result (P3.4).</summary>
/// <param name="OutputMaxBytes">The largest result the agent may get; null: no output obligations.</param>
/// <param name="CheckOutput">The result must go to the decision service's output check before the agent sees it.</param>
public sealed record EnforcementPlan(int? TokenTtlSeconds, string? IdempotencyKey, bool FullAudit, int? OutputMaxBytes = null, bool CheckOutput = false);

/// <summary>Outcome of enforcement: forward with a tool token, or answer the agent with this status and body.</summary>
public sealed record EnforcementResult(bool Forward, int StatusCode, object? Body, string? ToolToken, DecisionResponse? Decision)
{
    /// <summary>For a forwarded call: what to do with the result (P3.4).</summary>
    public EnforcementPlan? Plan { get; init; }

    /// <summary>For a forwarded call: the agent's token, which the output check needs.</summary>
    public string? AgentToken { get; init; }

    /// <summary>The refusal code (<c>access_denied</c>, <c>approval_required</c>...); null when forwarded.</summary>
    public string? Error { get; init; }

    public static EnforcementResult Stop(int status, string error, string message, DecisionResponse? decision = null) =>
        new(false, status, new
        {
            error, message, decisionId = decision?.DecisionId, decision = decision?.Decision, reasons = decision?.Reasons,
            approvalId = decision?.ApprovalId, retryAfter = decision?.RetryAfterSeconds,
            acr_values = decision?.StepUp?.AcrValues, max_age = decision?.StepUp?.MaxAge,
            consent = decision?.Consent is { } c ? new { c.Agent, c.Tool, c.Task, c.Url } : null
        }, null, decision)
        { Error = error };

    /// <summary>Refusal code for a call stopped by a rate, quota, cost, run or loop limit.</summary>
    public const string LimitExceeded = "limit_exceeded";

    /// <summary>Refusal code when the user has not allowed this agent to use this tool for them (P2.6).</summary>
    public const string ConsentRequired = "consent_required";

    /// <summary>Refusal code when the user must sign in again more strongly (RFC 9470).</summary>
    public const string StepUpRequired = "insufficient_user_authentication";

    /// <summary>
    /// The RFC 9470 <c>WWW-Authenticate</c> challenge for a step-up refusal, e.g.
    /// <c>Bearer error="insufficient_user_authentication", acr_values="mfa", max_age=600</c>; null otherwise.
    /// </summary>
    public string? WwwAuthenticate => Challenge ?? (Error == StepUpRequired && Decision?.StepUp is { } s
        ? $"Bearer error=\"{StepUpRequired}\", error_description=\"A stronger or more recent sign-in is required\", acr_values=\"{s.AcrValues}\", max_age={s.MaxAge}"
        : null);

    /// <summary>A challenge set by the enforcement point itself, e.g. for a missing or invalid DPoP proof (P2.8).</summary>
    public string? Challenge { get; init; }

    /// <summary>The agent's token or DPoP proof was refused before any decision (RFC 9449 / RFC 6750 error codes).</summary>
    public static EnforcementResult Unauthorized(DpopCheck failed) =>
        Stop(StatusCodes.Status401Unauthorized, failed.Error!, failed.Description!) with { Challenge = Dpop.Challenge(failed.Error!, failed.Description!) };
}

public static partial class Obligations
{
    public const string AuditLevel = "audit.level";
    public const string TokenTtl = "downstream.token.ttl";
    public const string Idempotency = "idempotency";
    public const string IdempotencyHeader = "Idempotency-Key";

    /// <summary>
    /// Turns obligations into a plan. An obligation this enforcement point does not understand is a
    /// failure: a permit is only valid if every obligation attached to it can be carried out.
    /// </summary>
    public static (EnforcementPlan? Plan, EnforcementResult? Failure) Plan(DecisionResponse decision, IHeaderDictionary headers)
    {
        int? ttl = null; string? key = null; var full = false; int? maxBytes = null; var check = false;
        foreach (var o in decision.Obligations)
        {
            switch (o.Type)
            {
                case AuditLevel:
                    full = o.Value == "full";
                    break;
                case TokenTtl when int.TryParse(o.Value, out var t) && t > 0:
                    ttl = ttl is null ? t : Math.Min(ttl.Value, t);
                    break;
                case Idempotency:
                    key = headers[IdempotencyHeader].ToString();
                    if (!IdempotencyKeyPattern().IsMatch(key))
                        return (null, EnforcementResult.Stop(StatusCodes.Status428PreconditionRequired, "idempotency_key_required",
                            $"This tool has side effects: send an {IdempotencyHeader} header (1-128 characters: letters, digits, '-', '_', '.', ':').", decision));
                    break;
                case OutputObligations.MaxBytes when int.TryParse(o.Value, out var b) && b > 0:
                    maxBytes = maxBytes is null ? b : Math.Min(maxBytes.Value, b);
                    break;
                case OutputObligations.Validate or OutputObligations.Redact or OutputObligations.Scan:
                    check = true;
                    break;
                default:
                    return (null, EnforcementResult.Stop(StatusCodes.Status403Forbidden, "unsupported_obligation",
                        $"Obligation '{o.Type}' cannot be enforced here; failing closed.", decision));
            }
        }
        if (check) maxBytes ??= OutputObligations.DefaultMaxBytes;
        return (new EnforcementPlan(ttl, key, full, maxBytes, check), null);
    }

    [GeneratedRegex(@"^[A-Za-z0-9\-_.:]{1,128}$")]
    private static partial Regex IdempotencyKeyPattern();
}

public static class Outcomes
{
    /// <summary>Maps a non-permit decision to the HTTP answer the agent gets. Permits return null.</summary>
    public static EnforcementResult? ForNonPermit(DecisionResponse d) => d.Decision switch
    {
        DecisionOutcome.Permit or DecisionOutcome.PermitWithObligations => null,
        // Not forwarded: an approval workflow (Phase 2) will resume the call once a human approves it.
        DecisionOutcome.RequireApproval => EnforcementResult.Stop(StatusCodes.Status202Accepted, "approval_required",
            "This call needs human approval; it was not executed.", d),
        // RFC 9470: the body (and, over HTTP, WWW-Authenticate) says which sign-in is needed: acr_values and max_age.
        DecisionOutcome.RequireStepUp => EnforcementResult.Stop(StatusCodes.Status401Unauthorized, EnforcementResult.StepUpRequired,
            (d.Reasons.FirstOrDefault(r => r.Code is "STEPUP.CONFIRMATION_REQUESTED" or "STEPUP.CONFIRMATION_UNAVAILABLE")
             ?? d.Reasons.FirstOrDefault(r => r.Code == "STEPUP.REQUIRED"))?.Message ?? "The user must sign in again before this call.", d),
        // The user hasn't allowed this agent to use this tool: 403, with where to allow it.
        DecisionOutcome.RequireConsent => EnforcementResult.Stop(StatusCodes.Status403Forbidden, EnforcementResult.ConsentRequired,
            d.Reasons.FirstOrDefault(r => r.Code == "CONSENT.REQUIRED")?.Message ?? "The user has not allowed this agent to use this tool for them.", d),
        // Over a limit: 429, and retryAfter (seconds) in the body when waiting helps.
        _ when d.Reasons.Count > 0 && BudgetCodes.IsBudget(d.Reasons[0].Code) && d.Reasons[0].Code != BudgetCodes.Unavailable =>
            EnforcementResult.Stop(StatusCodes.Status429TooManyRequests, EnforcementResult.LimitExceeded, d.Reasons[0].Message, d),
        _ => EnforcementResult.Stop(StatusCodes.Status403Forbidden, "access_denied", d.Reasons.FirstOrDefault()?.Message ?? "Denied.", d)
    };
}

public static class Arguments
{
    /// <summary>
    /// Decision arguments = route values + top-level properties of a JSON object body. A body property
    /// that repeats a route value is refused, so the decision and the upstream call cannot disagree. So is anything else
    /// that would reach the tool without being decided on (P3.10): a query string, a body on a GET or DELETE, and names that
    /// differ only in case (many tools ignore case and take the last).
    /// </summary>
    public static async Task<(Dictionary<string, JsonElement>? Args, EnforcementResult? Failure)> ExtractAsync(
        HttpRequest request, IEnumerable<string> routeParameters, int maxBodyBytes, CancellationToken ct)
    {
        if (request.QueryString.HasValue && request.QueryString.Value is { Length: > 1 })
            return (null, EnforcementResult.Stop(StatusCodes.Status400BadRequest, "unexpected_query",
                "Tool calls take their arguments from the path and the JSON body; a query string is not accepted."));

        var args = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in routeParameters)
            if (request.RouteValues.TryGetValue(name, out var v) && v is not null)
            {
                args[name] = JsonSerializer.SerializeToElement(v.ToString());
                names.Add(name);
            }

        if (request.ContentLength is 0) return (args, null);
        if (!HttpMethods.IsPost(request.Method) && !HttpMethods.IsPut(request.Method) && !HttpMethods.IsPatch(request.Method))
            return HasBody(request)
                ? (null, EnforcementResult.Stop(StatusCodes.Status400BadRequest, "unexpected_body", $"A {request.Method} tool call takes no body."))
                : (args, null);
        if (request.ContentLength > maxBodyBytes)
            return (null, EnforcementResult.Stop(StatusCodes.Status413PayloadTooLarge, "body_too_large", $"Bodies over {maxBodyBytes} bytes are not accepted."));
        if (request.ContentType?.StartsWith("application/json", StringComparison.OrdinalIgnoreCase) != true)
            return (null, EnforcementResult.Stop(StatusCodes.Status415UnsupportedMediaType, "json_required", "Tool calls with a body must send application/json."));

        request.EnableBuffering(bufferThreshold: maxBodyBytes, bufferLimit: maxBodyBytes);
        try
        {
            using var doc = await JsonDocument.ParseAsync(request.Body, cancellationToken: ct);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
                return (null, EnforcementResult.Stop(StatusCodes.Status400BadRequest, "invalid_body", "The JSON body must be an object."));
            foreach (var p in doc.RootElement.EnumerateObject())
            {
                if (!names.Add(p.Name))
                    return (null, EnforcementResult.Stop(StatusCodes.Status400BadRequest, "ambiguous_argument",
                        $"'{p.Name}' is set more than once (in the path or the body, ignoring case)."));
                args[p.Name] = p.Value.Clone();
            }
        }
        catch (JsonException)
        {
            return (null, EnforcementResult.Stop(StatusCodes.Status400BadRequest, "invalid_body", "The body is not valid JSON."));
        }
        catch (IOException)
        {
            return (null, EnforcementResult.Stop(StatusCodes.Status413PayloadTooLarge, "body_too_large", $"Bodies over {maxBodyBytes} bytes are not accepted."));
        }
        finally
        {
            if (request.Body.CanSeek) request.Body.Position = 0;
        }
        return (args, null);
    }

    /// <summary>A body may follow: by its length, its transfer encoding, or (HTTP/2 needs neither) what the server saw.</summary>
    private static bool HasBody(HttpRequest request) =>
        request.ContentLength > 0 || request.Headers.TransferEncoding.Count > 0
        || request.HttpContext.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpRequestBodyDetectionFeature>()?.CanHaveBody == true;
}

/// <summary>
/// One enforcement cycle for a tool call: decide, check obligations, mint the downstream token.
/// Every failure to reach the gateway is a refusal (fail closed).
/// </summary>
public sealed class Enforcer(DecisionClient decisions, ToolTokenClient tokens, IOptions<EnforcementOptions> options, ILogger<Enforcer> logger,
    DpopGuard dpop, EnforcementMetrics? metrics = null)
{
    public async Task<EnforcementResult> EnforceAsync(HttpContext http, ToolDescriptor tool, IEnumerable<string> routeParameters)
    {
        using var span = EnforcementMetrics.ActivitySource.StartActivity("gateway.enforce " + tool.Id);
        span?.SetTag("gateway.pep", "http");
        span?.SetTag("gateway.tool", tool.Id);
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        var result = await EnforceCoreAsync(http, tool, routeParameters);
        var outcome = result.Forward ? "forwarded" : result.Error ?? "refused";
        span?.SetTag("gateway.result", outcome);
        if (result.Decision is { } d) span?.SetTag("gateway.decision_id", d.DecisionId);
        metrics?.Record("http", tool.Id, outcome, System.Diagnostics.Stopwatch.GetElapsedTime(started));
        return result;
    }

    private async Task<EnforcementResult> EnforceCoreAsync(HttpContext http, ToolDescriptor tool, IEnumerable<string> routeParameters)
    {
        var ct = http.RequestAborted;
        // The agent's token, and for a DPoP-bound token a fresh proof from its key for this request (P2.8).
        var check = await dpop.CheckAsync(http);
        if (!check.Ok) return EnforcementResult.Unauthorized(check);
        var agentToken = check.Token!;
        var binding = tool.Http ?? throw new InvalidOperationException($"Tool {tool.Id} has no HTTP binding.");

        var (args, failure) = await Arguments.ExtractAsync(http.Request, routeParameters, options.Value.MaxBodyBytes, ct);
        if (failure is not null) return failure;

        try
        {
            var decision = await decisions.DecideAsync(agentToken, new DecisionRequest
            {
                Tool = tool.Id,
                Arguments = args!,
                RequestId = http.Request.Headers["X-Request-Id"].FirstOrDefault(),
                // The agent run the call belongs to (P2.4 run limits, P3.4 taint); without it the token's task_id is the run.
                RunId = RunIds.Of(http.Request.Headers[RunIds.Header].FirstOrDefault()),
                TraceId = System.Diagnostics.Activity.Current?.TraceId.ToString()
            }, ct);
            http.Response.Headers["X-Gateway-Decision-Id"] = decision.DecisionId;

            if (Outcomes.ForNonPermit(decision) is { } stop) return stop;
            var (plan, obligationFailure) = Obligations.Plan(decision, http.Request.Headers);
            if (obligationFailure is not null) return obligationFailure;

            var toolToken = await tokens.ExchangeAsync(agentToken, binding.Audience, decision.DecisionId, plan!.TokenTtlSeconds, ct);
            if (plan.FullAudit)
                logger.LogInformation("Forwarding {Tool} decision {DecisionId} ({Decision}{Shadow}) idempotency={Key}",
                    tool.Id, decision.DecisionId, decision.Decision, decision.ShadowDecision is { } s ? $", shadow {s}" : "", plan.IdempotencyKey);
            return new EnforcementResult(true, StatusCodes.Status200OK, null, toolToken, decision) { Plan = plan, AgentToken = agentToken };
        }
        catch (AgentUnauthorizedException)
        {
            return EnforcementResult.Stop(StatusCodes.Status401Unauthorized, "invalid_token", "The agent token was not accepted.");
        }
        catch (GatewayUnavailableException ex)
        {
            logger.LogError(ex, "Enforcement for {Tool} failed closed", tool.Id);
            return EnforcementResult.Stop(StatusCodes.Status503ServiceUnavailable, "gateway_unavailable", "The decision gateway is unavailable; the call was not executed.");
        }
    }
}

/// <summary>Run ids as agents send them (<c>Gateway-Run</c> header, or MCP <c>_meta</c>): short, plain, or ignored.</summary>
public static class RunIds
{
    public const string Header = "Gateway-Run";

    public static string? Of(string? s) =>
        s is { Length: > 0 and <= 128 } && s.All(ch => char.IsAsciiLetterOrDigit(ch) || ch is '-' or '_' or '.' or ':') ? s : null;
}
