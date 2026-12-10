import { describe, expect, it } from "vitest";
import { agentLimitsForm, describeStepUp, describeToolLimits, effectiveToolLimits, toAgentLimits } from "../limits";

describe("limits", () => {
  it("fills tool limits from the tier defaults", () => {
    expect(effectiveToolLimits({ riskTier: 3 }).ratePerMinute).toBe(20);
    expect(effectiveToolLimits({ riskTier: 0, limits: { ratePerMinute: 5 } }).ratePerMinute).toBe(5);
    expect(describeToolLimits({ riskTier: 3, limits: { costUsd: 0.05, loopMaxRepeats: 3, loopWindowSeconds: 60 } }))
      .toEqual(["20 calls a minute per agent and user", "costs 0.05 USD a call", "loop: same call over 3 times in 60 s"]);
    expect(describeToolLimits({ riskTier: 1, limits: { ratePerMinute: 0, loopMaxRepeats: 0 } })).toEqual([]);
  });

  it("turns the agent form into limits and back", () => {
    const form = agentLimitsForm({ costPerRunUsd: 0.25, maxCallsPerRun: 20 });
    expect(form).toEqual({ ratePerMinute: "", costPerDayUsd: "", costPerRunUsd: "0.25", maxCallsPerRun: "20", maxRunMinutes: "" });
    expect(toAgentLimits({ ...form, maxRunMinutes: " 30 " })).toEqual({ costPerRunUsd: 0.25, maxCallsPerRun: 20, maxRunMinutes: 30 });
    expect(toAgentLimits(agentLimitsForm(null))).toBeNull();
  });
});

describe("step-up", () => {
  it("defaults to MFA within 10 minutes for tier 3 only", () => {
    expect(describeStepUp({ riskTier: 3 })).toBe("MFA sign-in within 10 minutes");
    expect(describeStepUp({ riskTier: 2 })).toBeNull();
    expect(describeStepUp({ riskTier: 2, stepUp: { maxAgeSeconds: 60 } })).toBe("MFA sign-in within 1 minute");
    expect(describeStepUp({ riskTier: 3, stepUp: { required: false } })).toBeNull();
  });
});
