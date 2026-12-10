import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ApprovalsApi, RegistryApi } from "../api";
import { SessionContext } from "../context";
import type { CallApproval } from "../types";
import { ApprovalCard } from "../views/CallApprovals";

const pending: CallApproval = {
  id: "apr_1", status: "Pending", summary: "invoice-assistant for user:alice wants to run payments.pay: amount = 2500",
  subject: "user:alice", actors: ["agent:invoice-assistant"], agent: "invoice-assistant", agentOwner: "group:finance-engineering",
  tool: "payments.pay", riskTier: 3, arguments: { invoiceId: "INV-42", amount: 2500, currency: "USD" },
  argumentsHash: "sha256:0123456789abcdef0123", resource: "invoice:INV-42",
  reasons: [{ code: "ARGUMENT.APPROVAL_REQUIRED", message: "Payments over 1,000 need human approval." }],
  approvers: ["role:gateway.approver"], decisionId: "dec_1", createdAt: "2026-12-09T10:00:00Z", expiresAt: "2026-12-09T11:00:00Z",
  canDecide: true
};

function renderCard(approval: CallApproval, decide = vi.fn().mockResolvedValue({ ...approval, status: "Approved" }), stepUp = vi.fn()) {
  const onDone = vi.fn();
  const api = { decide } as unknown as ApprovalsApi;
  render(
    <SessionContext.Provider value={{ api: {} as RegistryApi, approvals: api, me: null, notify: () => {}, stepUp }}>
      <ApprovalCard approval={approval} api={api} onDone={onDone} />
    </SessionContext.Provider>
  );
  return { decide, onDone, stepUp };
}

describe("ApprovalCard", () => {
  it("shows what the agent wants to do, for whom, and why it was held", () => {
    renderCard(pending);
    expect(screen.getByText(pending.summary)).toBeInTheDocument();
    expect(screen.getByText("user:alice")).toBeInTheDocument();
    expect(screen.getByText("ARGUMENT.APPROVAL_REQUIRED")).toBeInTheDocument();
    expect(screen.getByText(/"amount": 2500/)).toBeInTheDocument();
  });

  it("approves with the note", async () => {
    const { decide, onDone } = renderCard(pending);
    fireEvent.change(screen.getByLabelText(/Note/), { target: { value: "INV-42 checked" } });
    fireEvent.click(screen.getByRole("button", { name: "Approve" }));
    await waitFor(() => expect(onDone).toHaveBeenCalled());
    expect(decide).toHaveBeenCalledWith("apr_1", "approve", "INV-42 checked");
  });

  it("disables both decisions, with the reason, when separation of duties forbids them", () => {
    renderCard({ ...pending, canDecide: false, whyNot: "You are the user this call acts for; someone else must decide it." });
    expect(screen.getByRole("button", { name: "Approve" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Reject" })).toBeDisabled();
    expect(screen.getByRole("note")).toHaveTextContent("someone else must decide it");
  });

  it("asks for a fresh MFA sign-in before approving a tier-3 call, but still lets you reject", () => {
    const { decide, stepUp } = renderCard({ ...pending, stepUpToApprove: true });
    expect(screen.getByRole("note")).toHaveTextContent("authenticator code from the last 10 minutes");
    expect(screen.queryByRole("button", { name: "Approve" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Sign in again to approve" }));
    expect(stepUp).toHaveBeenCalled();
    expect(decide).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: "Reject" })).toBeEnabled();
  });

  it("offers no decision once the request is decided", () => {
    renderCard({ ...pending, status: "Used", decidedBy: "user:bob", decidedAt: "2026-12-09T10:05:00Z", usedAt: "2026-12-09T10:06:00Z" });
    expect(screen.queryByRole("button", { name: "Approve" })).not.toBeInTheDocument();
    expect(screen.getByText(/approved by user:bob/)).toBeInTheDocument();
  });
});
