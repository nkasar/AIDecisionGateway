using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using DecisionGateway.Abstractions;

namespace DecisionGateway.Decision.Engine;

/// <summary>
/// Decision metrics (meter <c>DecisionGateway.Decision</c>). Tool and agent tags only carry registered ids
/// (anything else is <c>unknown</c>), so a caller cannot blow up metric cardinality with made-up names.
/// </summary>
public sealed class DecisionMetrics
{
    public const string MeterName = "DecisionGateway.Decision";

    private readonly Counter<long> _decisions;
    private readonly Counter<long> _shadowed;
    private readonly Histogram<double> _duration;
    private readonly Histogram<double> _stageDuration;
    private readonly Counter<long> _budgetRefused;
    private readonly Counter<long> _budgetSoftLimit;
    private readonly Counter<long> _outputChecks;
    private readonly Counter<long> _policyWouldDeny;
    private readonly Counter<long> _guardrailVerdicts;
    private readonly Counter<long> _guardrailWouldBlock;
    private readonly Counter<long> _policyMatches;
    private readonly Counter<long> _runTainted;
    private readonly Histogram<int> _riskScore;
    private readonly Counter<long> _riskSignals;
    private readonly Counter<long> _toolFailures;
    private readonly Counter<long> _errorStorms;
    private readonly Histogram<double> _guardrailDuration;

    // Counted here and read by the meter, from 0: a counter that first appears with its first failure shows no increase.
    private readonly ConcurrentDictionary<string, long> _failures = new(new[]
    {
        "APPROVAL.UNAVAILABLE", "AUDIT.UNAVAILABLE", "BUDGET.UNAVAILABLE", "CONSENT.REVOCATIONS_UNAVAILABLE", "DELEGATION.UNAVAILABLE",
        "ENGINE.STAGE_ERROR", "ENGINE.TIMEOUT", "FGA.UNAVAILABLE", "GUARDRAIL.UNAVAILABLE", "KILLSWITCH.UNAVAILABLE", "OUTPUT.UNAVAILABLE",
        "POLICY.EVALUATION_ERROR", "POLICY.UNAVAILABLE", "RUN.LEDGER_UNAVAILABLE", "STEPUP.CONFIRMATION_UNAVAILABLE"
    }.Select(c => KeyValuePair.Create(c, 0L)));

    public DecisionMetrics(IMeterFactory meters)
    {
        var meter = meters.Create(MeterName);
        _decisions = meter.CreateCounter<long>("gateway.decisions", "{decision}",
            "Decisions returned, by outcome, tool and agent.");
        _shadowed = meter.CreateCounter<long>("gateway.decisions.shadowed", "{decision}",
            "Shadow-mode calls let through that enforcement would have stopped (\"would deny\"), by the outcome enforcement would have returned.");
        _duration = meter.CreateHistogram<double>("gateway.decision.duration", "ms",
            "Time to decide, including audit.",
            advice: new InstrumentAdvice<double> { HistogramBucketBoundaries = [0.5, 1, 2, 3, 4, 5, 6, 8, 10, 12, 15, 20, 25, 30, 40, 50, 75, 100, 250, 500, 1000, 2500, 5000, 9000] });
        _stageDuration = meter.CreateHistogram<double>("gateway.decision.stage.duration", "ms",
            "Time spent in each decision stage, and in the audit write that follows them (stage Audit).",
            advice: new InstrumentAdvice<double> { HistogramBucketBoundaries = [0.1, 0.25, 0.5, 1, 2, 5, 10, 25, 50, 100, 250, 500] });
        _budgetRefused = meter.CreateCounter<long>("gateway.budget.refusals", "{call}",
            "Calls refused by a rate, quota, cost, run or loop limit, by code, tool and agent.");
        _policyWouldDeny = meter.CreateCounter<long>("gateway.policy.would_deny", "{decision}",
            "Decisions a shadow policy would have denied (P2.7), by policy, tool and agent. Watch this before enforcing a policy.");
        _guardrailVerdicts = meter.CreateCounter<long>("gateway.guardrail.verdicts", "{verdict}",
            "Guardrail verdicts (P3.1), by provider, verdict (pass, flag, block, or the error: timeout, error, unavailable), mode and tool.");
        _guardrailWouldBlock = meter.CreateCounter<long>("gateway.guardrail.would_block", "{call}",
            "Calls a guardrail in shadow mode would have blocked, by provider and tool. Watch this before enforcing it.");
        _guardrailDuration = meter.CreateHistogram<double>("gateway.guardrail.duration", "ms",
            "Time each guardrail provider took on one call.",
            advice: new InstrumentAdvice<double> { HistogramBucketBoundaries = [0.25, 0.5, 1, 2, 5, 10, 25, 50, 100, 150, 250, 500, 1000] });
        _outputChecks = meter.CreateCounter<long>("gateway.output.checks", "{result}",
            "Tool results checked before the agent saw them (P3.4), by tool, verdict (pass, modified, withheld) and whether the run was tainted.");
        _budgetSoftLimit = meter.CreateCounter<long>("gateway.budget.soft_limit", "{event}",
            "A limit passed 80% of its value (once per window), by code, tool and agent.");
        _policyMatches = meter.CreateCounter<long>("gateway.policy.matches", "{decision}",
            "Decisions an enforced forbid policy denied or held for approval, by policy, result (deny, approval), tool and agent. tainted-run here is the approval load provenance causes (P3.3).");
        _runTainted = meter.CreateCounter<long>("gateway.run.tainted", "{event}",
            "Runs tainted (P3.3), by how (untrusted: a tool whose results are untrusted; scan: the output check flagged a result; agent: the agent reported it) and source (the tool, or the reporting agent).");
        _riskScore = meter.CreateHistogram<int>("gateway.risk.score", "{score}",
            "Risk score of each scored call (P3.6), 0-100.",
            advice: new InstrumentAdvice<int> { HistogramBucketBoundaries = [0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100] });
        _riskSignals = meter.CreateCounter<long>("gateway.risk.signals", "{signal}", "Risk signals raised, by code.");
        _toolFailures = meter.CreateCounter<long>("gateway.tool.failures", "{call}", "Permitted calls whose tool failed, as reported by enforcement points.");
        _errorStorms = meter.CreateCounter<long>("gateway.risk.error_storms", "{pause}", "Agents paused for a user after an error storm.");
        meter.CreateObservableCounter("gateway.check.failures",
            () => _failures.Select(f => new Measurement<long>(f.Value, new KeyValuePair<string, object?>("gateway.code", f.Key))),
            "{answer}", "Answers that say a check could not be done (something is down or too slow), by reason code. Not the refusals a policy or limit makes.");
    }

    /// <summary>Counts the reasons that say a check couldn't be done. The codes are the gateway's own, never a caller's.</summary>
    internal void Failed(IEnumerable<Reason> reasons)
    {
        foreach (var r in reasons)
            if (_failures.ContainsKey(r.Code) || r.Code.EndsWith("UNAVAILABLE", StringComparison.Ordinal))
                _failures.AddOrUpdate(r.Code, 1, (_, n) => n + 1);
    }

    internal void BudgetRefused(string code, ToolDescriptor tool, AgentDescriptor? agent) =>
        _budgetRefused.Add(1, new TagList { { "gateway.code", code }, { "gateway.tool", tool.Id }, { "gateway.agent", agent?.Id ?? "unknown" } });

    internal void PolicyWouldDeny(string policy, ToolDescriptor tool, AgentDescriptor? agent) =>
        _policyWouldDeny.Add(1, new TagList { { "gateway.policy", policy }, { "gateway.tool", tool.Id }, { "gateway.agent", agent?.Id ?? "unknown" } });

    internal void Guardrail(GuardrailTrace t, ToolDescriptor tool, AgentDescriptor? agent)
    {
        var verdict = t.Verdict?.ToString().ToLowerInvariant() ?? t.Error ?? "error";
        _guardrailVerdicts.Add(1, new TagList
        {
            { "gateway.guardrail", t.Provider }, { "gateway.guardrail_verdict", verdict },
            { "gateway.guardrail_mode", t.Mode.ToString() }, { "gateway.guardrail_phase", t.Phase.ToString().ToLowerInvariant() }, { "gateway.tool", tool.Id }
        });
        _guardrailDuration.Record(t.DurationMs, new TagList { { "gateway.guardrail", t.Provider } });
        if (t is { Mode: GuardrailMode.Shadow, Verdict: GuardrailVerdict.Block })
            _guardrailWouldBlock.Add(1, new TagList { { "gateway.guardrail", t.Provider }, { "gateway.tool", tool.Id }, { "gateway.agent", agent?.Id ?? "unknown" } });
    }

    internal void Output(string tool, OutputVerdict verdict, bool tainted) =>
        _outputChecks.Add(1, new TagList { { "gateway.tool", tool }, { "gateway.output_verdict", verdict.ToString().ToLowerInvariant() }, { "gateway.tainted", tainted } });

    internal void PolicyMatched(string policy, string result, ToolDescriptor tool, AgentDescriptor? agent) =>
        _policyMatches.Add(1, new TagList { { "gateway.policy", policy }, { "gateway.policy_result", result }, { "gateway.tool", tool.Id }, { "gateway.agent", agent?.Id ?? "unknown" } });

    /// <summary>A run was tainted: <paramref name="how"/> is untrusted, scan or agent.</summary>
    public void RunTainted(string how, string source) =>
        _runTainted.Add(1, new TagList { { "gateway.taint", how }, { "gateway.source", source } });

    internal void BudgetSoftLimit(string code, ToolDescriptor tool, AgentDescriptor? agent) =>
        _budgetSoftLimit.Add(1, new TagList { { "gateway.code", code }, { "gateway.tool", tool.Id }, { "gateway.agent", agent?.Id ?? "unknown" } });

    internal void RiskScored(RiskTrace risk, ToolDescriptor tool, AgentDescriptor agent)
    {
        _riskScore.Record(risk.Score, new TagList { { "gateway.tool", tool.Id }, { "gateway.agent", agent.Id } });
        foreach (var s in risk.Signals)
            _riskSignals.Add(1, new TagList { { "gateway.risk_signal", s.Code }, { "gateway.tool", tool.Id }, { "gateway.agent", agent.Id } });
    }

    internal void ToolFailed(string tool, AgentDescriptor agent) =>
        _toolFailures.Add(1, new TagList { { "gateway.tool", tool }, { "gateway.agent", agent.Id } });

    internal void ErrorStorm(AgentDescriptor agent) => _errorStorms.Add(1, new TagList { { "gateway.agent", agent.Id } });

    internal void Record(DecisionResponse response, ToolDescriptor? tool, AgentDescriptor? agent, string? enforcementPoint, double totalMs)
    {
        var toolTag = tool?.Id ?? "unknown";
        var agentTag = agent?.Id ?? "unknown";
        var tags = new TagList
        {
            { "gateway.outcome", response.Decision.ToString() },
            { "gateway.tool", toolTag },
            { "gateway.agent", agentTag },
            { "gateway.via_pep", enforcementPoint is not null }
        };
        _decisions.Add(1, tags);
        Failed(response.Reasons);
        _duration.Record(totalMs, new TagList { { "gateway.outcome", response.Decision.ToString() }, { "gateway.tool", toolTag } });
        foreach (var s in response.Stages)
            _stageDuration.Record(s.DurationMs, new TagList { { "gateway.stage", s.Stage }, { "gateway.stage_result", s.Result } });
        if (response.ShadowDecision is { } shadow)
            _shadowed.Add(1, new TagList { { "gateway.would_be", shadow.ToString() }, { "gateway.tool", toolTag }, { "gateway.agent", agentTag } });
    }
}
