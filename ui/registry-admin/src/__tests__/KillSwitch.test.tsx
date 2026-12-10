import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { GatewayApi, RegistryApi } from "../api";
import { SessionContext, type Session } from "../context";
import type { AdminMe, KillSwitch as Switch } from "../types";
import { KillSwitch } from "../views/KillSwitch";

const operator: AdminMe = { actor: "user:bob", roles: ["audit.reader", "gateway.operator"], canReadAudit: true, canOperate: true, stepUpToOperate: false };
const engaged: Switch = { scope: "Agent", target: "support-copilot", reason: "incident 7", activatedBy: "user:bob", activatedAt: "2026-12-10T09:00:00Z" };

function renderSwitches(gateway: Partial<GatewayApi>, admin: AdminMe = operator) {
  const stepUp = vi.fn();
  const notify = vi.fn();
  const session: Session = {
    api: {} as RegistryApi, me: null, notify, stepUp, admin,
    gateway: { switches: vi.fn().mockResolvedValue([]), search: vi.fn().mockResolvedValue({ items: [], next: null }), ...gateway } as GatewayApi
  };
  render(<SessionContext.Provider value={session}><KillSwitch /></SessionContext.Provider>);
  return { stepUp, notify, gateway: session.gateway! };
}

describe("KillSwitch", () => {
  it("engages a switch on one agent with the reason", async () => {
    const engage = vi.fn().mockResolvedValue({ ...engaged, auditId: "adm_1" });
    const { notify } = renderSwitches({ engage });
    expect(await screen.findByText(/No kill switch is engaged/)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Which"), { target: { value: "support-copilot" } });
    fireEvent.change(screen.getByLabelText(/Why/), { target: { value: "incident 7" } });
    fireEvent.click(screen.getByRole("button", { name: "Engage" }));
    await waitFor(() => expect(engage).toHaveBeenCalledWith("Agent", "support-copilot", "incident 7"));
    expect(notify).toHaveBeenCalledWith("Kill switch engaged: agent support-copilot is stopped.");
  });

  it("lists engaged switches and releases one with a reason", async () => {
    const release = vi.fn().mockResolvedValue(undefined);
    renderSwitches({ switches: vi.fn().mockResolvedValue([engaged]), release });
    expect(await screen.findByText("incident 7")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Release…" }));
    fireEvent.change(screen.getByLabelText("Why release it"), { target: { value: "fixed" } });
    fireEvent.click(screen.getByRole("button", { name: "Release" }));
    await waitFor(() => expect(release).toHaveBeenCalledWith("Agent", "support-copilot", "fixed"));
  });

  it("asks an operator without a recent MFA sign-in to sign in again before any change", async () => {
    const { stepUp } = renderSwitches({ switches: vi.fn().mockResolvedValue([engaged]) }, { ...operator, stepUpToOperate: true });
    expect(await screen.findByRole("note")).toHaveTextContent("authenticator code from the last 10 minutes");
    expect(screen.getByRole("button", { name: "Engage" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Release…" })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Sign in again to change switches" }));
    expect(stepUp).toHaveBeenCalled();
  });

  it("shows audit readers what is engaged, but no way to change it", async () => {
    renderSwitches({ switches: vi.fn().mockResolvedValue([engaged]) }, { ...operator, roles: ["audit.reader"], canOperate: false });
    expect(await screen.findByText("incident 7")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Release…" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Engage" })).not.toBeInTheDocument();
  });
});
