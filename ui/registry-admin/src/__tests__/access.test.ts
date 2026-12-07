import { cellState, fourEyesBlock, lifecycleActions } from "../access";
import type { Agent, Grant, ToolSummary } from "../types";

const agent = (over: Partial<Agent> = {}): Agent => ({
  id: "support-copilot", description: "", owner: "team", autonomy: "Delegated", riskTier: 2, status: "Approved",
  enforcement: "Enforce", version: 1, lastChangedBy: "user:alice", updatedAt: "2026-01-01T00:00:00Z", tools: [], ...over
});
const tool = (over: Partial<ToolSummary> = {}): ToolSummary => ({
  id: "crm.lookup", description: "", owner: "team", riskTier: 1, sideEffect: "None", status: "Approved", enforcement: "Enforce", ...over
});
const grant = (status: Grant["status"], over: Partial<Grant> = {}): Grant => ({
  id: "g1", agentId: "support-copilot", toolId: "crm.lookup", status, requestedBy: "user:alice", requestedAt: "2026-01-01T00:00:00Z", ...over
});

describe("cellState", () => {
  it("shows an approved grant as granted", () => {
    expect(cellState(agent(), tool(), [grant("Approved")]).kind).toBe("granted");
  });
  it("shows an open request as requested", () => {
    expect(cellState(agent(), tool(), [grant("Requested")]).kind).toBe("requested");
  });
  it("ignores revoked and rejected grants and other pairs", () => {
    expect(cellState(agent(), tool(), [grant("Revoked"), grant("Rejected"), grant("Approved", { toolId: "other" })]).kind).toBe("none");
  });
  it("blocks a tool riskier than the agent's tier", () => {
    const s = cellState(agent({ riskTier: 1 }), tool({ riskTier: 3 }), []);
    expect(s).toEqual({ kind: "blocked", why: "agent tier 1 < tool tier 3" });
  });
  it("blocks retired items", () => {
    expect(cellState(agent({ status: "Retired" }), tool(), []).kind).toBe("blocked");
    expect(cellState(agent(), tool({ status: "Retired" }), []).kind).toBe("blocked");
  });
  it("still shows an existing grant on a suspended agent", () => {
    expect(cellState(agent({ status: "Suspended" }), tool(), [grant("Approved")]).kind).toBe("granted");
  });
});

describe("fourEyesBlock", () => {
  const me = { actor: "user:alice", roles: ["registry.editor", "registry.approver"] };
  it("blocks approving your own change", () => expect(fourEyesBlock(me, "user:Alice")).not.toBeNull());
  it("allows approving someone else's change", () => expect(fourEyesBlock(me, "user:bob")).toBeNull());
});

describe("lifecycleActions", () => {
  it("offers suspend for an approved item and reactivate for a suspended one", () => {
    expect(lifecycleActions("Approved").map(a => a.action)).toContain("suspend");
    expect(lifecycleActions("Suspended").map(a => a.action)).toContain("reactivate");
    expect(lifecycleActions("Retired")).toEqual([]);
  });
});
