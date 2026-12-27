using System.Text.Json;
using System.Text.Json.Nodes;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace DecisionGateway.Decision.Engine.Guardrails;

/// <summary>What the output check answers the enforcement point: an HTTP status and either a verdict or an error.</summary>
public sealed record OutputCheckOutcome(int Status, OutputCheckResponse? Response = null, string? Error = null, string? Message = null);

/// <summary>
/// The output check (P3.4): runs a tool's output guardrails on its result before the agent sees it, for the
/// enforcement point that called the tool. The obligations of the original decision say what to do:
/// <list type="bullet">
/// <item><c>schema</c> (enforced): a result that doesn't match is withheld (<c>OUTPUT.INVALID</c>).</item>
/// <item><c>pii</c>: entities in <c>output.redact</c> (those the agent's classification doesn't cover) are masked as
/// <c>&lt;ENTITY&gt;</c>; anything else found is recorded.</item>
/// <item><c>injection</c>: text that looks like instructions is wrapped as data (spotlighting), never removed, and the
/// run is tainted in the run ledger, so the starter policy <c>tainted-run</c> asks a person before calls that change things.</item>
/// <item>A check that can't run withholds tier-2+ results (<c>OUTPUT.UNAVAILABLE</c>); lower tiers pass, noted.</item>
/// <item>Shadow checks run and are recorded but change nothing.</item>
/// </list>
/// Every check is an audit record (kind <c>output</c>) linked to the decision; findings carry places, never the text.
/// </summary>
public sealed class OutputGuard(
    IAuditSink audit,
    IRegistry registry,
    IEnumerable<IGuardrailProvider> providers,
    DecisionMetrics? metrics = null,
    IRunLedger? ledger = null,
    TimeProvider? clock = null,
    ILogger<OutputGuard>? logger = null)
{
    private readonly GuardrailRunner _runner = new(providers, logger);
    private readonly ILogger _logger = (ILogger?)logger ?? NullLogger.Instance;
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;

    public async Task<OutputCheckOutcome> CheckAsync(string decisionId, GatewayPrincipal principal, string? enforcementPoint,
        OutputCheckRequest request, CancellationToken ct)
    {
        var decision = await audit.GetAsync(decisionId, ct);
        if (decision is null || decision.Kind is not null)
            return new(404, Error: "not_found", Message: $"No decision '{decisionId}'.");
        if (decision.Tenant != principal.TenantId || decision.Subject != principal.Subject || !decision.Actors.SequenceEqual(principal.Actors))
            return new(403, Error: "forbidden", Message: "That decision was made for another caller.");
        if (decision.Decision is not (DecisionOutcome.Permit or DecisionOutcome.PermitWithObligations))
            return new(409, Error: "not_permitted", Message: "That call was not permitted, so there is no result to check.");

        var tool = await registry.ForTenant(decision.Tenant).GetToolAsync(decision.Tool, ct);
        var uses = tool?.Guardrails?.Output ?? [];
        var redact = (decision.Obligations.FirstOrDefault(o => o.Type == OutputObligations.Redact)?.Value ?? "")
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToHashSet(StringComparer.Ordinal);

        // Work on an object: a result that isn't one is checked as { "result": ... }, so findings still have a JSON pointer.
        var original = request.Content?.DeepClone();
        var wrapped = original is not JsonObject;
        var root = original as JsonObject ?? new JsonObject { ["result"] = original };

        var traces = tool is null || uses.Length == 0
            ? []
            : await Task.WhenAll(uses.Select(u => _runner.RunAsync(u, tool, GuardrailPhase.Output, ContentFor(u, root, request.Kind), Empty, ct)));
        foreach (var t in traces) metrics?.Guardrail(t, tool!, null);

        var reasons = new List<Reason>();
        var withheld = false;
        foreach (var t in traces.Where(t => t.Mode == GuardrailMode.Enforce))
        {
            if (t.Error is not null)
            {
                if (tool!.RiskTier >= GuardrailsStage.FailClosedFromTier)
                {
                    withheld = true;
                    reasons.Add(new Reason("OUTPUT.UNAVAILABLE", $"The {t.Provider} check could not run on the result ({t.Error}); tier-{GuardrailsStage.FailClosedFromTier}+ results are withheld."));
                }
                else reasons.Add(new Reason("OUTPUT.NOT_CHECKED", $"The {t.Provider} check could not run on the result ({t.Error}); passed unchecked below tier {GuardrailsStage.FailClosedFromTier}."));
            }
            else if (t.Verdict == GuardrailVerdict.Block)
            {
                withheld = true;
                var kinds = string.Join(", ", t.Findings.Select(f => f.Kind).Distinct().Take(5));
                reasons.Add(t.Provider == GuardrailProviders.Schema
                    ? new Reason("OUTPUT.INVALID", $"The result does not match the tool's output schema ({kinds}).")
                    : new Reason("OUTPUT." + t.Provider.ToUpperInvariant(), $"The {t.Provider} check withheld the result ({kinds})."));
            }
        }

        var tainted = false;
        var modified = false;
        DataClassification? given = null;
        if (!withheld)
        {
            // P3.3: PII the agent may see and gets (not masked) counts towards the run's classification.
            given = traces.Where(t => t is { Mode: GuardrailMode.Enforce, Provider: GuardrailProviders.Pii, Error: null })
                .SelectMany(t => t.Findings)
                .Where(f => f.Kind.StartsWith("pii.", StringComparison.Ordinal) && !redact.Contains(f.Kind[4..]))
                .Select(f => (DataClassification?)OutputObligations.ClassOf(f.Kind[4..]))
                .Where(c => c >= DataClassification.Confidential)
                .Max();

            // Mask what the agent isn't cleared for (PII), then wrap suspected instructions as data (injection).
            var masks = traces.Where(t => t is { Mode: GuardrailMode.Enforce, Provider: GuardrailProviders.Pii, Error: null })
                .SelectMany(t => t.Findings)
                .Where(f => f is { Start: not null, End: not null } && f.Kind.StartsWith("pii.", StringComparison.Ordinal) && redact.Contains(f.Kind[4..]))
                .ToList();
            foreach (var group in masks.GroupBy(f => f.Location))
                modified |= Mask(root, group.Key, group);
            var masked = masks.Select(f => f.Kind[4..]).Distinct().Order(StringComparer.Ordinal).ToList();
            if (masked.Count > 0)
                reasons.Add(new Reason("OUTPUT.REDACTED", $"Masked {string.Join(", ", masked)}: this agent is not cleared to see them."));

            var suspicious = traces.Where(t => t is { Mode: GuardrailMode.Enforce, Verdict: GuardrailVerdict.Flag } && t.Provider != GuardrailProviders.Pii)
                .SelectMany(t => t.Findings)
                .Where(f => !f.Kind.EndsWith(".unscanned", StringComparison.Ordinal) && !f.Kind.EndsWith(".deferred", StringComparison.Ordinal))
                .Select(f => f.Location).Distinct().ToList();
            foreach (var at in suspicious)
                modified |= Edit(root, at, text => OutputJson.Spotlight(text, decision.Tool));
            if (suspicious.Count > 0)
            {
                tainted = true;
                reasons.Add(new Reason("OUTPUT.TAINTED",
                    $"The result has text that looks like instructions ({string.Join(", ", suspicious)}); it was marked as data, and calls in this run that change things need approval."));
            }

            // Text too long to scan could hide anything: the run is tainted as if it had been seen (P3.10).
            var unread = traces.Where(t => t is { Mode: GuardrailMode.Enforce, Verdict: GuardrailVerdict.Flag } && t.Provider != GuardrailProviders.Pii)
                .SelectMany(t => t.Findings)
                .Where(f => f.Kind.EndsWith(".unscanned", StringComparison.Ordinal))
                .Select(f => f.Location).Distinct().Except(suspicious).ToList();
            if (unread.Count > 0)
            {
                tainted = true;
                reasons.Add(new Reason("OUTPUT.TAINTED",
                    $"The result has text too long to scan ({string.Join(", ", unread)}); calls in this run that change things need approval."));
            }
        }
        var shadow = traces.Where(t => t is { Mode: GuardrailMode.Shadow, Verdict: not GuardrailVerdict.Pass and not null }).Select(t => t.Provider).ToList();
        if (shadow.Count > 0) reasons.Add(new Reason("OUTPUT.SHADOW", "Shadow checks found something (not acted on): " + string.Join(", ", shadow) + "."));

        var key = RunKey.Of(decision.Tenant, decision.Subject, decision.Actors, decision.RunId ?? decision.TaskId);
        if ((tainted || given is not null) && ledger is not null)
        {
            try
            {
                if (tainted)
                {
                    await ledger.MarkTaintedAsync(key, decision.Tool, ct);
                    metrics?.RunTainted("scan", decision.Tool);
                }
                if (given is { } level) await ledger.RaiseClassificationAsync(key, level, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Taint that can't be recorded must not be lost silently: withhold instead.
                _logger.LogError(ex, "Could not record {Tool} decision {DecisionId} in the run ledger; withholding the result", decision.Tool, decisionId);
                withheld = true;
                reasons.Add(new Reason("OUTPUT.UNAVAILABLE", "The run ledger is unavailable, so what this result carries (taint or classification) could not be recorded; the result is withheld."));
            }
        }

        var verdict = withheld ? OutputVerdict.Withheld : modified ? OutputVerdict.Modified : OutputVerdict.Pass;
        var checkId = "out_" + Guid.CreateVersion7().ToString("N");
        var content = withheld ? null : wrapped ? root["result"]?.DeepClone() : root;
        var record = new AuditRecord
        {
            DecisionId = checkId,
            Kind = AuditKinds.Output,
            OutputOf = decisionId,
            Timestamp = _clock.GetUtcNow(),
            Tenant = decision.Tenant,
            Subject = decision.Subject,
            Actors = decision.Actors,
            Tool = decision.Tool,
            Resource = decision.Resource,
            // The hash of what the tool returned, never the result itself.
            ArgumentsHash = CanonicalJson.Hash(new Dictionary<string, JsonElement> { ["result"] = JsonSerializer.SerializeToElement(request.Content) }),
            Decision = withheld ? DecisionOutcome.Deny : DecisionOutcome.Permit,
            Reasons = reasons,
            TraceId = System.Diagnostics.Activity.Current?.TraceId.ToString(),
            TaskId = decision.TaskId,
            RunId = decision.RunId,
            EnforcementPoint = enforcementPoint,
            Guardrails = traces.Length > 0 ? traces : null
        };
        await audit.AppendAsync(record, ct);
        metrics?.Output(decision.Tool, verdict, tainted);
        metrics?.Failed(reasons);

        return new(200, new OutputCheckResponse { CheckId = checkId, Verdict = verdict, Content = content, Reasons = reasons, Tainted = tainted });
    }

    private static readonly IReadOnlyDictionary<string, JsonElement> Empty = new Dictionary<string, JsonElement>();

    /// <summary>
    /// What a provider looks at: the result's top-level properties (or those the use names). For MCP the schema checks
    /// <c>structuredContent</c>, and only text blocks are read (images and blobs are left as empty objects, so block
    /// indexes in findings still point at the right place).
    /// </summary>
    private static IReadOnlyDictionary<string, JsonElement> ContentFor(GuardrailUse use, JsonObject root, string kind)
    {
        var mcp = kind == "mcp";
        if (mcp && use.Provider == GuardrailProviders.Schema)
            return root["structuredContent"] is JsonObject structured
                ? structured.ToDictionary(p => p.Key, p => JsonSerializer.SerializeToElement(p.Value), StringComparer.Ordinal)
                : new Dictionary<string, JsonElement>();

        var content = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var (name, value) in root)
        {
            if (use.Arguments.Length > 0 && !use.Arguments.Contains(name)) continue;
            if (mcp && name == "content" && value is JsonArray blocks)
            {
                var texts = new JsonArray([.. blocks.Select(b => (JsonNode)(b is JsonObject o && (string?)o["type"] == "text"
                    ? new JsonObject { ["text"] = o["text"]?.DeepClone() } : new JsonObject()))]);
                content[name] = JsonSerializer.SerializeToElement(texts);
            }
            else if (!mcp || name is "content" or "structuredContent")
                content[name] = JsonSerializer.SerializeToElement(value);
        }
        return content;
    }

    /// <summary>Replaces each span in the string at <paramref name="pointer"/> with <c>&lt;ENTITY&gt;</c>.</summary>
    private static bool Mask(JsonObject root, string pointer, IEnumerable<GuardrailFinding> findings) => Edit(root, pointer, text =>
    {
        // Right to left, so earlier spans keep their offsets; overlapping spans merge into the first.
        var spans = findings.Select(f => (Start: f.Start!.Value, End: f.End!.Value, Entity: f.Kind[4..]))
            .Where(s => s.Start >= 0 && s.End <= text.Length && s.Start < s.End)
            .OrderByDescending(s => s.Start).ToList();
        var result = text;
        var limit = int.MaxValue;
        foreach (var (start, end, entity) in spans)
        {
            var stop = Math.Min(end, limit);
            if (stop <= start) continue;
            result = result[..start] + $"<{entity}>" + result[stop..];
            limit = start;
        }
        return result;
    });

    /// <summary>Rewrites the string at a JSON pointer; false when the pointer doesn't lead to a string.</summary>
    private static bool Edit(JsonObject root, string pointer, Func<string, string> change)
    {
        var parts = pointer.Split('/').Skip(1).Select(p => p.Replace("~1", "/").Replace("~0", "~")).ToArray();
        if (parts.Length == 0) return false;
        JsonNode? parent = root;
        for (var i = 0; i < parts.Length - 1 && parent is not null; i++)
            parent = parent is JsonObject o ? o[parts[i]] : parent is JsonArray a && int.TryParse(parts[i], out var n) && n < a.Count ? a[n] : null;
        var last = parts[^1];
        switch (parent)
        {
            case JsonObject o when o[last] is JsonValue v && v.TryGetValue<string>(out var s):
                o[last] = change(s);
                return true;
            case JsonArray a when int.TryParse(last, out var n) && n < a.Count && a[n] is JsonValue v && v.TryGetValue<string>(out var s):
                a[n] = change(s);
                return true;
            default:
                return false;
        }
    }
}
