using System.Diagnostics;
using System.Text.Json;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace DecisionGateway.Decision.Engine.Guardrails;

/// <summary>
/// Stage 6a: content checks on the arguments (P3.1), between argument rules and policy. Runs the tool's input
/// guardrails in parallel, each within its time budget (default 150 ms), and records every verdict for the audit.
/// <list type="bullet">
/// <item>Block (enforced) denies the call with <c>GUARDRAIL.&lt;PROVIDER&gt;</c>.</item>
/// <item>Flag (enforced) becomes <c>context.guardrails</c> for policy; the starter policy asks a person to approve
/// flagged calls to tier-2+ tools.</item>
/// <item>A provider that can't answer (timeout, error, unknown) denies calls to tier-2+ tools with
/// <c>GUARDRAIL.UNAVAILABLE</c> and is noted for lower tiers (doc 07 §8: fail closed from tier 2).</item>
/// <item>Shadow providers run and are recorded and counted ("would block") but change nothing.</item>
/// </list>
/// Without a Policy stage (no Cedar bundle configured) nothing would act on a flag, so this stage asks for approval
/// itself for flagged tier-2+ calls (<c>GUARDRAIL.FLAGGED</c>), as the starter policy would.
/// </summary>
public sealed class GuardrailsStage(
    IEnumerable<IGuardrailProvider> providers,
    DecisionMetrics? metrics = null,
    ILogger<GuardrailsStage>? logger = null,
    PolicyDecidesGuardrailFlags? policy = null) : IDecisionStage
{
    public const int FailClosedFromTier = 2;

    private readonly Dictionary<string, IGuardrailProvider> _providers =
        providers.GroupBy(p => p.Name, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.Last(), StringComparer.Ordinal);
    private readonly ILogger _logger = (ILogger?)logger ?? NullLogger.Instance;

    public string Name => "Guardrails";
    public int Order => 610;

    public async ValueTask<StageResult> EvaluateAsync(DecisionContext ctx, CancellationToken ct)
    {
        if (ctx.Tool is not { Guardrails.Input: { Length: > 0 } uses } tool) return StageResult.Continue;

        var traces = await Task.WhenAll(uses.Select(u => RunAsync(u, tool, ctx.Request.Arguments, ct)));
        ctx.Guardrails.AddRange(traces);
        foreach (var t in traces) metrics?.Guardrail(t, tool, ctx.Agent);

        foreach (var t in traces.Where(t => t.Mode == GuardrailMode.Enforce))
        {
            if (t.Verdict == GuardrailVerdict.Block)
            {
                var kinds = string.Join(", ", t.Findings.Select(f => f.Kind).Distinct().Take(5));
                return StageResult.Deny("GUARDRAIL." + t.Provider.ToUpperInvariant(),
                    $"The {t.Provider} guardrail blocked the call" + (kinds.Length > 0 ? $" ({kinds})." : "."));
            }
            if (t.Error is not null && tool.RiskTier >= FailClosedFromTier)
                return StageResult.Deny("GUARDRAIL.UNAVAILABLE",
                    $"The {t.Provider} guardrail could not check the call ({t.Error}); tier-{FailClosedFromTier}+ tools fail closed.");
        }

        var notes = new List<string>();
        var flagged = traces.Where(t => t is { Mode: GuardrailMode.Enforce, Verdict: GuardrailVerdict.Flag }).Select(t => t.Provider).ToList();
        if (flagged.Count > 0) notes.Add("flagged by " + string.Join(", ", flagged));
        if (flagged.Count > 0 && policy is null && tool.RiskTier >= FailClosedFromTier)
        {
            var kinds = traces.Where(t => flagged.Contains(t.Provider)).SelectMany(t => t.Findings).Select(f => f.Kind).Distinct().Take(5);
            return new StageResult.EscalateResult(DecisionOutcome.RequireApproval, new Reason("GUARDRAIL.FLAGGED",
                $"The {string.Join(", ", flagged)} guardrail flagged the arguments ({string.Join(", ", kinds)}); tier-{FailClosedFromTier}+ calls need a person's approval."));
        }
        var unavailable = traces.Where(t => t is { Mode: GuardrailMode.Enforce, Error: not null }).Select(t => t.Provider).ToList();
        if (unavailable.Count > 0) notes.Add("not checked (fail open below tier 2): " + string.Join(", ", unavailable));
        var wouldBlock = traces.Where(t => t is { Mode: GuardrailMode.Shadow, Verdict: GuardrailVerdict.Block }).Select(t => t.Provider).ToList();
        if (wouldBlock.Count > 0) notes.Add("shadow would block: " + string.Join(", ", wouldBlock));
        return notes.Count > 0 ? StageResult.Ok(string.Join("; ", notes)) : StageResult.Continue;
    }

    private async Task<GuardrailTrace> RunAsync(GuardrailUse use, ToolDescriptor tool, IReadOnlyDictionary<string, JsonElement> arguments, CancellationToken ct)
    {
        var started = Stopwatch.GetTimestamp();
        GuardrailTrace Trace(string? version, GuardrailVerdict? verdict = null, GuardrailResult? r = null, string? error = null) => new()
        {
            Provider = use.Provider,
            Version = version,
            Phase = GuardrailPhase.Input,
            Mode = use.Mode,
            Verdict = verdict,
            Score = r?.Score ?? 0,
            Findings = r?.Findings ?? [],
            DurationMs = Stopwatch.GetElapsedTime(started).TotalMilliseconds,
            Error = error
        };

        if (!_providers.TryGetValue(use.Provider, out var provider) || !provider.Phases.HasFlag(GuardrailPhase.Input))
            return Trace(null, error: "unavailable");

        var content = use.Arguments.Length == 0
            ? arguments
            : use.Arguments.Where(arguments.ContainsKey).ToDictionary(a => a, a => arguments[a], StringComparer.Ordinal);
        var input = new GuardrailInput(tool.Id, tool.RiskTier, GuardrailPhase.Input, content, use, arguments);
        var timeout = TimeSpan.FromMilliseconds(use.TimeoutMs ?? GuardrailProviders.DefaultTimeoutMs);

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        try
        {
            // On the thread pool, and waited on with the timeout, so a provider that ignores its token still can't hold the decision up.
            var result = await Task.Run(() => provider.EvaluateAsync(input, cts.Token).AsTask(), cts.Token).WaitAsync(timeout, ct);
            return Trace(provider.Version, result.Verdict, result);
        }
        catch (Exception ex) when (ex is TimeoutException || (ex is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return Trace(provider.Version, error: "timeout");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Guardrail {Provider} failed on {Tool}", use.Provider, tool.Id);
            return Trace(provider.Version, error: "error");
        }
    }
}

/// <summary>Registered with the Policy stage: Cedar policy, not the Guardrails stage, decides what a flag leads to.</summary>
public sealed class PolicyDecidesGuardrailFlags;
