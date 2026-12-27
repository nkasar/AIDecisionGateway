using System.Text.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.Enforcement.Core;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

namespace DecisionGateway.McpProxy;

/// <summary>
/// The MCP proxy's tools/list and tools/call. Agents see only tools that are registered, whose upstream
/// definition matches its pin, and that the decision service says they may use. Every call is decided,
/// its obligations met, and forwarded with a short-lived token only that upstream server accepts.
/// </summary>
public sealed class GatewayMcpHandlers(
    UpstreamCatalog catalog,
    DecisionClient decisions,
    ToolTokenClient tokens,
    IHttpContextAccessor httpAccessor,
    ILogger<GatewayMcpHandlers> logger,
    OutputEnforcer outputs,
    EnforcementMetrics? metrics = null,
    ToolFailureReporter? failures = null)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public async ValueTask<ListToolsResult> ListToolsAsync(RequestContext<ListToolsRequestParams> request, CancellationToken ct)
    {
        var agentToken = AgentToken();
        var entries = await catalog.GetAsync(Tenancy.OfUncheckedToken(agentToken), ct);   // checked already: see AgentToken
        IReadOnlyList<string> visible;
        try { visible = await decisions.VisibleToolsAsync(agentToken, ct); }
        catch (AgentUnauthorizedException) { throw new McpException("The agent token was not accepted."); }
        catch (GatewayUnavailableException) { throw new McpException("The decision gateway is unavailable."); }

        return new ListToolsResult { Tools = Offer(entries, visible).ToList() };
    }

    /// <summary>Registered, pin-verified and visible to this caller; shown under the registry id.</summary>
    internal static IEnumerable<Tool> Offer(IReadOnlyDictionary<string, CatalogEntry> entries, IReadOnlyCollection<string> visible) =>
        entries.Values
            .Where(e => e.Offered && visible.Contains(e.Tool.Id))
            .OrderBy(e => e.Tool.Id, StringComparer.Ordinal)
            .Select(e => new Tool
            {
                Name = e.Tool.Id,
                Description = e.Upstream!.Description,
                InputSchema = e.Upstream.InputSchema,
                Annotations = e.Upstream.Annotations
            });

    public async ValueTask<CallToolResult> CallToolAsync(RequestContext<CallToolRequestParams> request, CancellationToken ct)
    {
        var name = request.Params?.Name ?? throw new McpException("Tool name is required.");
        using var span = EnforcementMetrics.ActivitySource.StartActivity("gateway.enforce " + name);
        span?.SetTag("gateway.pep", "mcp");
        var call = new CallTelemetry();
        var result = await CallCoreAsync(request, name, call, ct);
        span?.SetTag("gateway.tool", call.Tool);
        span?.SetTag("gateway.result", call.Outcome);
        if (call.DecisionId is not null) span?.SetTag("gateway.decision_id", call.DecisionId);
        metrics?.Record("mcp", call.Tool, call.Outcome, call.Overhead ?? call.Elapsed);
        return result;
    }

    /// <summary>What one call did, for metrics: the overhead stops when the upstream call starts.</summary>
    private sealed class CallTelemetry
    {
        private readonly long _started = System.Diagnostics.Stopwatch.GetTimestamp();
        public string Tool { get; set; } = "unknown";
        public string Outcome { get; set; } = "refused";
        public string? DecisionId { get; set; }
        public TimeSpan? Overhead { get; private set; }
        public TimeSpan Elapsed => System.Diagnostics.Stopwatch.GetElapsedTime(_started);
        public void Forwarding() { Overhead = Elapsed; Outcome = "forwarded"; }
    }

    private async Task<CallToolResult> CallCoreAsync(RequestContext<CallToolRequestParams> request, string name, CallTelemetry call, CancellationToken ct)
    {
        var agentToken = AgentToken();
        var entries = await catalog.GetAsync(Tenancy.OfUncheckedToken(agentToken), ct);   // the caller's tenant's tools only (P3.9)
        if (!entries.TryGetValue(name, out var entry) || !entry.Offered)
            return Refused(call, "tool_unavailable", $"Tool '{name}' is not offered by this gateway.");
        call.Tool = entry.Tool.Id;

        var args = request.Params!.Arguments is { } a
            ? a.ToDictionary(kv => kv.Key, kv => kv.Value)
            : new Dictionary<string, JsonElement>();

        var http = httpAccessor.HttpContext!;
        DecisionResponse decision;
        try
        {
            decision = await decisions.DecideAsync(agentToken, new DecisionRequest
            {
                Tool = entry.Tool.Id,
                Arguments = args,
                RequestId = http.Request.Headers["X-Request-Id"].FirstOrDefault(),
                TraceId = System.Diagnostics.Activity.Current?.TraceId.ToString(),
                // _meta (any MCP client) or the Gateway-Approval header (the gateway SDK, which can't touch _meta).
                Approval = ApprovalGrantOf(request.Params) ?? NonEmpty(http.Request.Headers[ApprovalHeader].FirstOrDefault()),
                RunId = RunIdOf(MetaString(request.Params, RunMetaKey) ?? NonEmpty(http.Request.Headers[RunHeader].FirstOrDefault())),
                // Step-up for a user away from the screen: confirm this call on their device (CIBA).
                ConfirmOnDevice = string.Equals(MetaString(request.Params, ConfirmMetaKey) ?? http.Request.Headers[ConfirmHeader].FirstOrDefault(),
                    ConfirmOnDevice, StringComparison.OrdinalIgnoreCase)
            }, ct);
        }
        catch (AgentUnauthorizedException) { return Refused(call, "invalid_token", "The agent token was not accepted."); }
        catch (GatewayUnavailableException) { return Refused(call, "gateway_unavailable", "The decision gateway is unavailable; the call was not executed."); }
        call.DecisionId = decision.DecisionId;

        if (Outcomes.ForNonPermit(decision) is { } stop) return Refused(call, stop);
        var (plan, failure) = Obligations.Plan(decision, http.Request.Headers);
        if (failure is not null) return Refused(call, failure);

        try
        {
            var toolToken = await tokens.ExchangeAsync(agentToken, entry.Tool.Mcp!.Audience, decision.DecisionId, plan!.TokenTtlSeconds, ct);
            call.Forwarding();
            using var time = CancellationTokenSource.CreateLinkedTokenSource(ct);
            time.CancelAfter(catalog.CallLimit);
            await using var upstream = await catalog.ConnectForCallAsync(entry.Tool.Mcp.Server, toolToken, plan.IdempotencyKey, time.Token);
            var upstreamArgs = args.ToDictionary(kv => kv.Key, kv => (object?)kv.Value);
            var result = await upstream.CallToolAsync(entry.Tool.Mcp.Tool, upstreamArgs, cancellationToken: time.Token);
            if (result.IsError == true) failures?.Failed(agentToken, decision.DecisionId, null, "the tool returned an error"); // P3.6
            if (plan.OutputMaxBytes is not null)
            {
                // Output obligations (P3.4): the agent gets the checked result, or a refusal saying why not.
                var json = JsonSerializer.SerializeToNode(result, McpJsonUtilities.DefaultOptions);
                var bytes = System.Text.Encoding.UTF8.GetByteCount(json?.ToJsonString() ?? "");
                var forwarded = new EnforcementResult(true, 200, null, toolToken, decision) { Plan = plan, AgentToken = agentToken };
                var outcome = await outputs.ApplyAsync(forwarded, entry.Tool, json, bytes, "mcp", ct);
                if (outcome.Withheld)
                {
                    call.Outcome = outcome.Error!;
                    return Refused(EnforcementResult.Stop(0, outcome.Error!, outcome.Message!, decision) with
                    {
                        Body = new { error = outcome.Error, message = outcome.Message, decisionId = decision.DecisionId, checkId = outcome.Check?.CheckId, reasons = outcome.Check?.Reasons }
                    });
                }
                if (outcome.Check is { Verdict: not OutputVerdict.Pass })
                    result = outcome.Content.Deserialize<CallToolResult>(McpJsonUtilities.DefaultOptions) ?? result;
                if (outcome.Check is { } check)
                {
                    result.Meta ??= new System.Text.Json.Nodes.JsonObject();
                    result.Meta["io.decisiongateway/outputCheck"] = check.CheckId;
                    if (check.Tainted) result.Meta["io.decisiongateway/tainted"] = true;
                }
            }
            if (plan.FullAudit)
                logger.LogInformation("Forwarded {Tool} decision {DecisionId} ({Decision}) idempotency={Key} upstreamError={IsError}",
                    entry.Tool.Id, decision.DecisionId, decision.Decision, plan.IdempotencyKey, result.IsError);
            result.Meta ??= new System.Text.Json.Nodes.JsonObject();
            result.Meta["io.decisiongateway/decisionId"] = decision.DecisionId;
            return result;
        }
        catch (GatewayUnavailableException) { return Refused(call, "gateway_unavailable", "Could not obtain a tool token; the call was not executed."); }
        catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
        {
            logger.LogWarning(ex, "Upstream call for {Tool} got no answer in {Seconds} s", entry.Tool.Id, catalog.CallLimit.TotalSeconds);
            failures?.Failed(agentToken, decision.DecisionId, null, "timeout");
            call.Outcome = "upstream_error";
            return Refused("upstream_error", NoAnswer(entry.Tool, catalog.CallLimit), decision);
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or McpException && !ct.IsCancellationRequested)
        {
            logger.LogWarning(ex, "Upstream call for {Tool} failed", entry.Tool.Id);
            failures?.Failed(agentToken, decision.DecisionId, null, ex.GetType().Name);
            call.Outcome = "upstream_error";
            return Refused("upstream_error", $"The tool server failed: {ex.Message}" + MayHaveRun(entry.Tool), decision);
        }
    }

    /// <summary>The proxy doesn't know whether the call was carried out, and says so.</summary>
    internal static string NoAnswer(ToolDescriptor tool, TimeSpan limit) =>
        $"The tool server gave no answer in {limit.TotalSeconds:0} seconds." + MayHaveRun(tool);

    private static string MayHaveRun(ToolDescriptor tool) => tool.SideEffect == SideEffect.None ? ""
        : " The call may still have been carried out: check before calling again, and use the same Idempotency-Key.";

    private static CallToolResult Refused(CallTelemetry call, string error, string message)
    {
        call.Outcome = error;
        return Refused(error, message);
    }

    private static CallToolResult Refused(CallTelemetry call, EnforcementResult r)
    {
        call.Outcome = r.Error ?? "refused";
        return Refused(r);
    }

    /// <summary>Key in a tools/call's <c>_meta</c> for the signed approval grant of a call that needed approval.</summary>
    public const string ApprovalMetaKey = "io.decisiongateway/approval";

    public const string ApprovalHeader = "Gateway-Approval";

    /// <summary>Key in a tools/call's <c>_meta</c> for the agent run the call belongs to (per-run limits).</summary>
    public const string RunMetaKey = "io.decisiongateway/run";

    public const string RunHeader = RunIds.Header;

    /// <summary>
    /// Key in a tools/call's <c>_meta</c> (or the <c>Gateway-Confirm</c> header) asking, when the call needs step-up, for a
    /// confirmation on the user's device: the value <c>device</c>.
    /// </summary>
    public const string ConfirmMetaKey = "io.decisiongateway/confirm";

    public const string ConfirmHeader = "Gateway-Confirm";
    public const string ConfirmOnDevice = "device";

    private static string? NonEmpty(string? s) => string.IsNullOrWhiteSpace(s) ? null : s;

    private static string? MetaString(CallToolRequestParams? p, string key) =>
        p?.Meta?[key] is System.Text.Json.Nodes.JsonValue v && v.TryGetValue<string>(out var s) && !string.IsNullOrWhiteSpace(s) ? s : null;

    /// <summary>A run id goes into budget keys: letters, digits and <c>-_.:</c>, at most 128 characters; anything else is ignored.</summary>
    internal static string? RunIdOf(string? s) => RunIds.Of(s);

    internal static string? ApprovalGrantOf(CallToolRequestParams? p) =>
        p?.Meta?[ApprovalMetaKey] is System.Text.Json.Nodes.JsonValue v && v.TryGetValue<string>(out var s) && !string.IsNullOrWhiteSpace(s) ? s : null;

    private string AgentToken()
    {
        // Authentication already checked the token and, for a DPoP-bound one, its proof.
        var (_, token) = Dpop.ParseAuthorization(httpAccessor.HttpContext?.Request.Headers.Authorization);
        return token ?? throw new McpException("Send the agent's gateway token as 'DPoP <token>' or 'Bearer <token>'.");
    }

    // MCP reports refusals as tool results with isError, so the agent's model can read the reason.
    private static CallToolResult Refused(EnforcementResult r) => new()
    {
        IsError = true,
        Content = [new TextContentBlock { Text = JsonSerializer.Serialize(r.Body, Json) }]
    };

    private static CallToolResult Refused(string error, string message, DecisionResponse? d = null) =>
        Refused(EnforcementResult.Stop(0, error, message, d));
}
