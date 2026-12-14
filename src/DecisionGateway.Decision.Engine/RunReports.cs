using System.Text.RegularExpressions;
using DecisionGateway.Abstractions;

namespace DecisionGateway.Decision.Engine;

/// <summary>What a taint report answers: an HTTP status and the run's state, or an error.</summary>
public sealed record RunReportOutcome(int Status, RunState? State = null, string? Error = null, string? Message = null);

/// <summary>
/// An agent (through the SDK) reports untrusted content it read outside the gateway, such as a web page it fetched
/// itself (P3.3). The run is tainted like after a call to an untrusted tool, under the source <c>agent: ...</c>. There
/// is no way to clear taint: it expires (ADR 0012). Each report is an audit record (kind <c>run</c>).
/// </summary>
public sealed partial class RunReports(IRunLedger ledger, IAuditSink audit, TimeProvider? clock = null, DecisionMetrics? metrics = null)
{
    public const string SourcePrefix = "agent: ";

    private readonly TimeProvider _clock = clock ?? TimeProvider.System;

    public async Task<RunReportOutcome> TaintAsync(GatewayPrincipal principal, RunTaintRequest request, string? runHeader, CancellationToken ct)
    {
        if (principal.Actors.Count == 0 && principal.Subject.StartsWith("user:", StringComparison.Ordinal))
            return new(403, Error: "agent_required", Message: "Only an agent can report content it read.");
        if (request.Source is not { } source || !SourcePattern().IsMatch(source))
            return new(400, Error: "invalid_source", Message: "source must be 1-64 characters: letters, digits, spaces and . - _ : /");
        var run = request.RunId ?? (string.IsNullOrEmpty(runHeader) ? null : runHeader);
        if (run is not null && !RunPattern().IsMatch(run))
            return new(400, Error: "invalid_run", Message: "Run ids are 1-128 characters: letters, digits, '-', '_', '.', ':'.");

        var key = RunKey.Of(principal.TenantId, principal.Subject, principal.Actors, run ?? principal.TaskId);
        var label = SourcePrefix + source.Trim();
        await ledger.MarkTaintedAsync(key, label, ct);
        metrics?.RunTainted("agent", principal.Actors.Count > 0 ? principal.Actors[0] : principal.Subject);
        await audit.AppendAsync(new AuditRecord
        {
            DecisionId = "run_" + Guid.CreateVersion7().ToString("N"),
            Kind = AuditKinds.Run,
            Timestamp = _clock.GetUtcNow(),
            Tenant = principal.TenantId,
            Subject = principal.Subject,
            Actors = principal.Actors,
            Tool = AuditKinds.RunTool,
            ArgumentsHash = CanonicalJson.Hash(new Dictionary<string, System.Text.Json.JsonElement> { ["source"] = System.Text.Json.JsonSerializer.SerializeToElement(label) }),
            Decision = DecisionOutcome.Permit,
            Reasons = [new Reason("RUN.TAINTED", $"The agent reported reading untrusted content ({label}); its run is tainted.")],
            TraceId = System.Diagnostics.Activity.Current?.TraceId.ToString(),
            TaskId = principal.TaskId,
            RunId = run
        }, ct);
        return new(200, await ledger.GetAsync(key, ct));
    }

    [GeneratedRegex(@"^[A-Za-z0-9 ._:/\-]{1,64}$")]
    private static partial Regex SourcePattern();

    [GeneratedRegex(@"^[A-Za-z0-9\-_.:]{1,128}$")]
    private static partial Regex RunPattern();
}
