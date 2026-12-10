import type { AgentLimits, ToolManifest } from "./types";

/** Tier defaults the gateway applies to tools (see ToolLimits.DefaultsFor). */
export function effectiveToolLimits(tool: Pick<ToolManifest, "riskTier" | "limits">) {
  const rate = [600, 300, 60, 20][Math.min(Math.max(tool.riskTier, 0), 3)];
  const m = tool.limits ?? {};
  return {
    ratePerMinute: m.ratePerMinute ?? rate,
    dailyQuota: m.dailyQuota ?? null,
    monthlyQuota: m.monthlyQuota ?? null,
    costUsd: m.costUsd ?? null,
    loopMaxRepeats: m.loopMaxRepeats ?? 20,
    loopWindowSeconds: m.loopWindowSeconds ?? 60
  };
}

/** One line per limit that applies, for people (0 or unset: no limit). */
export function describeToolLimits(tool: Pick<ToolManifest, "riskTier" | "limits">): string[] {
  const l = effectiveToolLimits(tool);
  const out: string[] = [];
  if (l.ratePerMinute) out.push(`${l.ratePerMinute} calls a minute per agent and user`);
  if (l.dailyQuota) out.push(`${l.dailyQuota} calls a day per user`);
  if (l.monthlyQuota) out.push(`${l.monthlyQuota} calls a month per user`);
  if (l.costUsd) out.push(`costs ${l.costUsd} USD a call`);
  if (l.loopMaxRepeats) out.push(`loop: same call over ${l.loopMaxRepeats} times in ${l.loopWindowSeconds} s`);
  return out;
}

export const AGENT_LIMIT_FIELDS: { key: keyof AgentLimits; label: string; step: string }[] = [
  { key: "ratePerMinute", label: "Calls a minute", step: "1" },
  { key: "costPerDayUsd", label: "Cost a day (USD)", step: "0.01" },
  { key: "costPerRunUsd", label: "Cost a run (USD)", step: "0.01" },
  { key: "maxCallsPerRun", label: "Calls a run", step: "1" },
  { key: "maxRunMinutes", label: "Minutes a run", step: "1" }
];

/** Form strings to limits: blank means unset; null when nothing is set. */
export function toAgentLimits(form: Record<keyof AgentLimits, string>): AgentLimits | null {
  const out: AgentLimits = {};
  for (const { key } of AGENT_LIMIT_FIELDS) {
    const v = form[key].trim();
    if (v !== "" && !Number.isNaN(Number(v))) out[key] = Number(v);
  }
  return Object.keys(out).length ? out : null;
}

export function agentLimitsForm(l: AgentLimits | null | undefined): Record<keyof AgentLimits, string> {
  const f = {} as Record<keyof AgentLimits, string>;
  for (const { key } of AGENT_LIMIT_FIELDS) f[key] = l?.[key] == null ? "" : String(l[key]);
  return f;
}

/** What a delegated call needs from the user's sign-in (step-up, P2.3), in words; null when nothing. */
export function describeStepUp(tool: Pick<ToolManifest, "riskTier" | "stepUp">): string | null {
  const p = tool.stepUp ?? (tool.riskTier >= 3 ? {} : { required: false });
  if (p.required === false) return null;
  const minutes = Math.round((p.maxAgeSeconds ?? 600) / 60);
  return `${(p.acr ?? "mfa") === "mfa" ? "MFA" : "a password"} sign-in within ${minutes} minute${minutes === 1 ? "" : "s"}`;
}
