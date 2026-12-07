import { render, screen } from "@testing-library/react";
import type { RegistryApi } from "../api";
import { SessionContext } from "../context";
import type { Agent, Me } from "../types";
import { LifecycleButtons } from "../views/LifecycleButtons";

const pending: Agent = {
  id: "report-bot", description: "", owner: "team", autonomy: "Autonomous", riskTier: 1, status: "PendingReview",
  enforcement: "Enforce", version: 3, lastChangedBy: "user:alice", updatedAt: "2026-01-01T00:00:00Z", tools: []
};

function renderAs(me: Me) {
  render(
    <SessionContext.Provider value={{ api: {} as RegistryApi, me, notify: () => {} }}>
      <LifecycleButtons type="agents" item={pending} onDone={() => {}} />
    </SessionContext.Provider>
  );
}

describe("LifecycleButtons", () => {
  it("disables Approve for the author of the change (four eyes)", () => {
    renderAs({ actor: "user:alice", roles: ["registry.editor", "registry.approver"] });
    const approve = screen.getByRole("button", { name: "Approve" });
    expect(approve).toBeDisabled();
    expect(approve).toHaveAttribute("title", expect.stringContaining("someone else"));
  });
  it("enables Approve for a different approver", () => {
    renderAs({ actor: "user:bob", roles: ["registry.editor", "registry.approver"] });
    expect(screen.getByRole("button", { name: "Approve" })).toBeEnabled();
  });
  it("disables Approve for a viewer", () => {
    renderAs({ actor: "user:carol", roles: ["registry.viewer"] });
    expect(screen.getByRole("button", { name: "Approve" })).toBeDisabled();
  });
});
