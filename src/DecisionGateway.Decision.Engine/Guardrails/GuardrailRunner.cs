using System.Diagnostics;
using System.Text.Json;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace DecisionGateway.Decision.Engine.Guardrails;

/// <summary>
/// Runs one guardrail provider on one piece of content within its time budget and turns the outcome into a trace.
/// Shared by the Guardrails stage (arguments) and the output check (tool results).
/// </summary>
public sealed class GuardrailRunner(IEnumerable<IGuardrailProvider> providers, ILogger? logger = null)
{
    private readonly Dictionary<string, IGuardrailProvider> _providers =
        providers.GroupBy(p => p.Name, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.Last(), StringComparer.Ordinal);
    private readonly ILogger _logger = logger ?? NullLogger.Instance;

    public async Task<GuardrailTrace> RunAsync(GuardrailUse use, ToolDescriptor tool, GuardrailPhase phase,
        IReadOnlyDictionary<string, JsonElement> content, IReadOnlyDictionary<string, JsonElement> arguments, CancellationToken ct)
    {
        var started = Stopwatch.GetTimestamp();
        GuardrailTrace Trace(string? version, GuardrailVerdict? verdict = null, GuardrailResult? r = null, string? error = null) => new()
        {
            Provider = use.Provider,
            Version = version,
            Phase = phase,
            Mode = use.Mode,
            Verdict = verdict,
            Score = r?.Score ?? 0,
            Findings = r?.Findings ?? [],
            DurationMs = Stopwatch.GetElapsedTime(started).TotalMilliseconds,
            Error = error
        };

        if (!_providers.TryGetValue(use.Provider, out var provider) || !provider.Phases.HasFlag(phase))
            return Trace(null, error: "unavailable");

        var input = new GuardrailInput(tool.Id, tool.RiskTier, phase, content, use, arguments, tool.Tenant);
        var timeout = TimeSpan.FromMilliseconds(use.TimeoutMs ??
            (phase == GuardrailPhase.Output ? GuardrailProviders.DefaultOutputTimeoutMs : GuardrailProviders.DefaultTimeoutMs));

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        try
        {
            // On the thread pool, and waited on with the timeout, so a provider that ignores its token still can't hold the call up.
            var result = await Task.Run(() => provider.EvaluateAsync(input, cts.Token).AsTask(), cts.Token).WaitAsync(timeout, ct);
            return Trace(provider.Version, result.Verdict, result);
        }
        catch (Exception ex) when (ex is TimeoutException || (ex is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return Trace(provider.Version, error: "timeout");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Guardrail {Provider} failed on {Tool} ({Phase})", use.Provider, tool.Id, phase);
            return Trace(provider.Version, error: "error");
        }
    }
}
