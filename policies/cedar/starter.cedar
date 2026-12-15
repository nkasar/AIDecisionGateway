// Starter policies (doc 06, section 3).
//
// Annotations:
//   @id       the policy's name; denials carry it as POLICY.<ID> (autonomous-irreversible -> POLICY.AUTONOMOUS_IRREVERSIBLE)
//   @message  what the caller and the audit are told
//   @advice("RequireApproval")  a match asks a person to approve the call instead of denying it; a valid approval
//             grant for the call then lets it through. Without @advice a forbid is a hard deny.
//   @mode("shadow")  evaluated but not enforced: matches are reported as "would deny" (audit and metrics), so a new
//             policy can be watched before it is switched on.

@id("autonomous-irreversible")
@advice("RequireApproval")
@message("An agent acting on its own (no user) needs a person's approval to run a tool whose effect cannot be undone.")
forbid (principal, action == Action::"tool.invoke", resource)
when { !context.delegated && resource.sideEffect == "irreversible" };

@id("tier3-outside-business-hours")
@advice("RequireApproval")
@message("Tier-3 tools outside business hours need a person's approval.")
forbid (principal, action == Action::"tool.invoke", resource)
when { resource.riskTier == 3 && !context.withinBusinessHours };

@id("classification-ceiling")
@message("The tool handles data above the agent's classification ceiling.")
forbid (principal, action == Action::"tool.invoke", resource)
when {
  principal has maxClassification && resource has classification &&
  resource.classification > principal.maxClassification
};

// Proposed by data-platform; in shadow until the would-deny numbers have been reviewed.
@id("autonomous-confidential")
@mode("shadow")
@message("Autonomous agents may not read confidential or restricted data.")
forbid (principal, action == Action::"tool.invoke", resource)
when { principal.autonomy == "autonomous" && resource has classification && resource.classification >= 2 };

// A guardrail (P3.1) found something suspicious but not certain, such as a secret-looking assignment, in the arguments
// of a call to a tool that changes things or handles sensitive data.
@id("guardrail-flagged")
@advice("RequireApproval")
@message("A content check flagged the arguments; calls to tier-2 and tier-3 tools need a person's approval.")
forbid (principal, action == Action::"tool.invoke", resource)
when { context has guardrails && context.guardrails.flagged && resource.riskTier >= 2 };

// Indirect prompt injection (P3.4, P3.3): earlier in this run the agent was given untrusted content: a tool whose
// results are untrusted (mail.read), a result with text that looked like instructions (marked as data), or content the
// agent reported reading. An agent that may have been steered by it doesn't change things or send data out alone.
@id("tainted-run")
@advice("RequireApproval")
@message("Context contains untrusted content from {run.sources}; calls that change things or send data out need a person's approval.")
forbid (principal, action == Action::"tool.invoke", resource)
when {
  context has run && context.run.tainted &&
  (resource.sideEffect != "none" || (resource has externalEgress && resource.externalEgress))
};

// Information flow (P3.3): once a run has been given restricted data, nothing in it may go outside the company.
@id("restricted-egress")
@message("This run has been given restricted data; tools that send data outside the company are blocked for it.")
forbid (principal, action == Action::"tool.invoke", resource)
when {
  context has run && context.run has maxClassification && context.run.maxClassification >= 3 &&
  resource has externalEgress && resource.externalEgress
};

// Risk (P3.6): the call looks unusual for this agent on several counts at once (a score of 70 needs three signals or
// more, e.g. a new tool, an unusual hour and a far higher amount than usual). Calls that change things wait for a person.
@id("high-risk")
@advice("RequireApproval")
@message("This call looks unusual for the agent (risk {risk.score}: {risk.signals}); calls that change things need a person's approval.")
forbid (principal, action == Action::"tool.invoke", resource)
when { context has risk && context.risk.score >= 70 && resource.sideEffect != "none" };
