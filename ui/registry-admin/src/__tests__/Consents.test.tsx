import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { ApiError, type GatewayApi, type RegistryApi } from "../api";
import { SessionContext, type Session } from "../context";
import type { AdminMe, MyConsents } from "../types";
import { Consents } from "../views/Consents";

const mine: MyConsents = {
  user: "user:alice",
  consents: [
    { user: "user:alice", agent: "invoice-assistant", tool: "payments.pay", kind: "Standing", grantedAt: "2026-12-10T09:00:00Z", expiresAt: null, task: null, active: true },
    { user: "user:alice", agent: "invoice-assistant", tool: "email.send", kind: "TimeBound", grantedAt: "2026-01-01T09:00:00Z", expiresAt: "2026-02-01T00:00:00Z", task: null, active: false }
  ],
  agents: [
    { id: "invoice-assistant", description: "Pays invoices", owner: "group:finance-engineering", tools: [
      { id: "invoices.get", description: "Read an invoice", riskTier: 1, sideEffect: "None" },
      { id: "payments.pay", description: "Pay an invoice", riskTier: 3, sideEffect: "Irreversible" }] },
    { id: "support-copilot", description: "Answers support questions", owner: "group:support", tools: [
      { id: "kb.search", description: "Search the knowledge base", riskTier: 0, sideEffect: "None" }] }
  ]
};

function renderConsents(gateway: Partial<GatewayApi>, request?: URLSearchParams, admin: AdminMe | null = null) {
  const notify = vi.fn();
  const stepUp = vi.fn();
  const session: Session = {
    api: {} as RegistryApi, me: null, notify, stepUp, admin,
    gateway: { myConsents: vi.fn().mockResolvedValue(mine), consents: vi.fn().mockResolvedValue([]), ...gateway } as GatewayApi
  };
  render(<SessionContext.Provider value={session}><Consents request={request} /></SessionContext.Provider>);
  return { notify, stepUp, gateway: session.gateway! };
}

describe("Consents", () => {
  it("lists the agents acting for me, with how long each tool is allowed", async () => {
    renderConsents({});
    const card = await screen.findByLabelText("Consents for invoice-assistant");
    expect(card).toHaveTextContent("payments.pay");
    expect(card).toHaveTextContent("until you revoke it");
    expect(card).toHaveTextContent("ended");
  });

  it("revokes one tool, or the whole agent with its tokens", async () => {
    const revokeConsent = vi.fn().mockResolvedValue(undefined);
    const revokeAgent = vi.fn().mockResolvedValue({ agent: "invoice-assistant", tools: ["payments.pay"] });
    const { notify } = renderConsents({ revokeConsent, revokeAgent });
    await screen.findByLabelText("Consents for invoice-assistant");

    fireEvent.click(screen.getAllByRole("button", { name: "Revoke" })[0]);
    await waitFor(() => expect(revokeConsent).toHaveBeenCalledWith("invoice-assistant", "payments.pay"));

    fireEvent.click(screen.getByRole("button", { name: "Revoke agent…" }));
    fireEvent.change(screen.getByLabelText("Why revoke it"), { target: { value: "not using it" } });
    fireEvent.click(screen.getByRole("button", { name: "Revoke everything" }));
    await waitFor(() => expect(revokeAgent).toHaveBeenCalledWith("invoice-assistant", "not using it"));
    expect(notify).toHaveBeenCalledWith("invoice-assistant can no longer act for you; the tokens it holds for you stopped working.");
  });

  it("opens a request from a refused call already filled in, and allows it for that task", async () => {
    const grantConsent = vi.fn().mockResolvedValue({ consents: [] });
    renderConsents({ grantConsent }, new URLSearchParams("agent=support-copilot&tool=kb.search&task=run-7"));
    expect(await screen.findByRole("note")).toHaveTextContent("support-copilot asked to use kb.search for you in task run-7");
    expect(screen.getByRole("checkbox", { name: /kb.search/ })).toBeChecked();
    expect(screen.getByRole("radio", { name: "For one task only" })).toBeChecked();

    fireEvent.click(screen.getByRole("button", { name: "Allow" }));
    await waitFor(() => expect(grantConsent).toHaveBeenCalledWith({ agent: "support-copilot", tools: ["kb.search"], kind: "Task", expiresAt: undefined, task: "run-7" }));
  });

  it("asks for a fresh sign-in before allowing a tier-3 tool", async () => {
    const grantConsent = vi.fn().mockRejectedValue(new ApiError(401, "insufficient_user_authentication", "Allowing an agent to use a tier-3 tool needs a sign-in…"));
    const { stepUp } = renderConsents({ grantConsent });
    await screen.findByLabelText("Consents for invoice-assistant");

    fireEvent.change(screen.getByLabelText("Agent"), { target: { value: "invoice-assistant" } });
    fireEvent.click(screen.getByRole("checkbox", { name: /payments.pay/ }));
    fireEvent.click(screen.getByRole("button", { name: "Allow" }));
    await waitFor(() => expect(grantConsent).toHaveBeenCalledWith(expect.objectContaining({ agent: "invoice-assistant", tools: ["payments.pay"], kind: "Standing" })));

    fireEvent.click(await screen.findByRole("button", { name: "Sign in again" }));
    expect(stepUp).toHaveBeenCalled();
  });

  it("shows admins every user's consents for an agent", async () => {
    const consents = vi.fn().mockResolvedValue([{ ...mine.consents[0], user: "user:bob" }]);
    renderConsents({ consents }, undefined, { actor: "user:carol", roles: ["audit.reader"], canReadAudit: true, canOperate: false, stepUpToOperate: false });
    expect(await screen.findByText("user:bob")).toBeInTheDocument();
    expect(consents).toHaveBeenCalledWith({ agent: "invoice-assistant" });
  });
});
