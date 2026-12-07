import type { Agent, Grant, Lifecycle, Me, ToolSummary } from "./types";

/** What one agent x tool cell of the access matrix shows. */
export type CellState =
  | { kind: "granted"; grant: Grant }
  | { kind: "requested"; grant: Grant }
  | { kind: "none" }
  | { kind: "blocked"; why: string };

/**
 * Mirrors the registry's own rules for approving access: both sides Approved and the agent's tier covering the
 * tool's. The server enforces them; the UI only explains up front why a cell cannot be granted.
 */
export function cellState(agent: Agent, tool: ToolSummary, grants: Grant[]): CellState {
  const live = grants.find(g => g.agentId === agent.id && g.toolId === tool.id && (g.status === "Approved" || g.status === "Requested"));
  if (live?.status === "Approved") return { kind: "granted", grant: live };
  if (live?.status === "Requested") return { kind: "requested", grant: live };
  if (agent.status === "Retired" || tool.status === "Retired") return { kind: "blocked", why: "retired" };
  if (agent.riskTier < tool.riskTier) return { kind: "blocked", why: `agent tier ${agent.riskTier} < tool tier ${tool.riskTier}` };
  return { kind: "none" };
}

export const canEdit = (me: Me | null) => !!me?.roles.includes("registry.editor");
export const canApprove = (me: Me | null) => !!me?.roles.includes("registry.approver");

/** Four-eyes: the server refuses an approval by the author; the UI says so before you click. */
export function fourEyesBlock(me: Me | null, author: string): string | null {
  return me && author.toLowerCase() === me.actor.toLowerCase() ? "You made this change; someone else must approve it." : null;
}

/** Lifecycle actions offered for an item in a given status (the server checks again). */
export function lifecycleActions(status: Lifecycle): { action: string; label: string; approver: boolean; danger?: boolean }[] {
  switch (status) {
    case "Draft": return [{ action: "submit", label: "Submit for review", approver: false }, { action: "approve", label: "Approve", approver: true }, { action: "retire", label: "Retire", approver: true, danger: true }];
    case "PendingReview": return [{ action: "approve", label: "Approve", approver: true }, { action: "retire", label: "Retire", approver: true, danger: true }];
    case "Approved": return [{ action: "suspend", label: "Suspend", approver: true, danger: true }, { action: "retire", label: "Retire", approver: true, danger: true }];
    case "Suspended": return [{ action: "reactivate", label: "Reactivate", approver: true }, { action: "retire", label: "Retire", approver: true, danger: true }];
    default: return [];
  }
}
