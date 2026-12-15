import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { GatewayApi, RegistryApi } from "../api";
import { SessionContext, type Session } from "../context";
import type { AdminMe, BaselineView, RiskPause } from "../types";
import { RiskBaseline } from "../views/RiskBaseline";

const operator: AdminMe = { actor: "user:bob", roles: ["audit.reader", "gateway.operator"], canReadAudit: true, canOperate: true, stepUpToOperate: false };
const needs = { calls: 50, days: 3, windowDays: 14 };
const hours = Array.from({ length: 24 }, (_, h) => (h >= 8 && h < 18 ? 10 : 0));
const ready: BaselineView = {
  agent: "support-copilot", refreshedAt: "2026-12-15T09:00:00Z", ready: true, needs,
  baseline: {
    agent: "support-copilot", ready: true, from: "2026-12-01T00:00:00Z", to: "2026-12-15T00:00:00Z", calls: 100, activeDays: 9,
    peakPerMinute: 4.5, hours, tools: [{ tool: "kb.search", calls: 75 }, { tool: "invoices.pay", calls: 25 }],
    amounts: [{ tool: "invoices.pay", count: 25, median: 120, p95: 900, max: 1500 }]
  }
};
const paused: RiskPause = { agent: "support-copilot", subject: "user:alice", reason: "50 errors in 5 minutes", since: "2026-12-15T09:00:00Z", until: "2026-12-15T09:15:00Z" };

function renderBaseline(gateway: Partial<GatewayApi>, admin: AdminMe = operator) {
  const notify = vi.fn();
  const stepUp = vi.fn();
  const session: Session = {
    api: {} as RegistryApi, me: null, notify, stepUp, admin,
    gateway: { baseline: vi.fn().mockResolvedValue(ready), pauses: vi.fn().mockResolvedValue([]), ...gateway } as GatewayApi
  };
  render(<SessionContext.Provider value={session}><RiskBaseline agent="support-copilot" /></SessionContext.Provider>);
  return { notify, stepUp, gateway: session.gateway! };
}

describe("RiskBaseline", () => {
  it("shows a ready baseline: usual tools, hours and amounts", async () => {
    const { gateway } = renderBaseline({});
    expect(await screen.findByText(/Ready: 100 permitted calls on 9 days/)).toBeInTheDocument();
    expect(gateway.baseline).toHaveBeenCalledWith("support-copilot");
    expect(screen.getByRole("table", { name: "Usual tools" })).toHaveTextContent("kb.search7575%");
    expect(screen.getByRole("table", { name: "Usual amounts" })).toHaveTextContent("invoices.pay25120");
    expect(screen.getByTitle("03:00 UTC: no calls (odd hour)")).toBeInTheDocument();
    expect(screen.getByTitle("09:00 UTC: 10 calls")).toBeInTheDocument();
  });

  it("says what a baseline still needs before its signals count", async () => {
    renderBaseline({ baseline: vi.fn().mockResolvedValue({ ...ready, ready: false, baseline: { ...ready.baseline!, ready: false, calls: 20, activeDays: 1 } }) });
    expect(await screen.findByRole("note")).toHaveTextContent("Still learning: 20 of 50 calls and 1 of 3 days");
  });

  it("explains an agent with no calls yet", async () => {
    renderBaseline({ baseline: vi.fn().mockResolvedValue({ ...ready, ready: false, baseline: null }) });
    expect(await screen.findByText(/No permitted calls in the last 14 days/)).toBeInTheDocument();
  });

  it("lists only this agent's pauses and lets an operator lift one with a reason", async () => {
    const liftPause = vi.fn().mockResolvedValue(undefined);
    const other = { ...paused, agent: "report-bot", subject: "user:carol" };
    const { notify } = renderBaseline({ pauses: vi.fn().mockResolvedValue([paused, other]), liftPause });
    expect(await screen.findByText("50 errors in 5 minutes")).toBeInTheDocument();
    expect(screen.queryByText("user:carol")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Lift…" }));
    fireEvent.change(screen.getByLabelText("Why lift it"), { target: { value: "tool fixed" } });
    fireEvent.click(screen.getByRole("button", { name: "Lift" }));
    await waitFor(() => expect(liftPause).toHaveBeenCalledWith("support-copilot", "user:alice", "tool fixed"));
    expect(notify).toHaveBeenCalledWith("Pause lifted: support-copilot can call tools for user:alice again.");
  });

  it("asks an operator without a recent MFA sign-in to sign in again before lifting", async () => {
    const { stepUp } = renderBaseline({ pauses: vi.fn().mockResolvedValue([paused]) }, { ...operator, stepUpToOperate: true });
    expect(await screen.findByRole("button", { name: "Lift…" })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Sign in again to lift a pause" }));
    expect(stepUp).toHaveBeenCalled();
  });

  it("shows audit readers the pauses, but no way to lift them", async () => {
    renderBaseline({ pauses: vi.fn().mockResolvedValue([paused]) }, { ...operator, roles: ["audit.reader"], canOperate: false });
    expect(await screen.findByText("50 errors in 5 minutes")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Lift…" })).not.toBeInTheDocument();
  });

  it("shows nothing to people without an audit or operator role", () => {
    const session: Session = { api: {} as RegistryApi, me: null, notify: vi.fn(), admin: null, gateway: {} as GatewayApi };
    const { container } = render(<SessionContext.Provider value={session}><RiskBaseline agent="support-copilot" /></SessionContext.Provider>);
    expect(container).toBeEmptyDOMElement();
  });
});
