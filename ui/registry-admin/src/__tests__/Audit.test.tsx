import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { GatewayApi, RegistryApi } from "../api";
import { SessionContext, type Session } from "../context";
import type { AdminMe, AuditRecord } from "../types";
import { Audit } from "../views/Audit";

const reader: AdminMe = { actor: "user:carol", roles: ["audit.reader"], canReadAudit: true, canOperate: false, stepUpToOperate: false };

const held: AuditRecord = {
  sequence: 41, decisionId: "dec_held", timestamp: "2026-12-10T09:00:00Z", tenant: "contoso", subject: "user:alice",
  actors: ["agent:invoice-assistant"], tool: "payments.pay", resource: "invoice:INV-42", argumentsHash: "sha256:0123456789abcdef0123456789",
  decision: "RequireApproval",
  reasons: [{ code: "ARGUMENT.APPROVAL_REQUIRED", message: "Payments over 1,000 need human approval." }],
  obligations: [], durationMs: 4.2, traceId: "4bf92f3577b34da6a3ce929d0e0e4736", approvalId: "apr_7", prevHash: "sha256:a", hash: "sha256:b",
  stages: [{ stage: "KillSwitch", result: "pass", durationMs: 0.1 }, { stage: "ArgumentRules", result: "RequireApproval", durationMs: 0.3, detail: "amount > 1000" }]
};
const paid: AuditRecord = { ...held, sequence: 44, decisionId: "dec_paid", decision: "PermitWithObligations", reasons: [{ code: "APPROVAL.GRANTED", message: "Approved in apr_7; grant used once." }] };

function renderAudit(gateway: Partial<GatewayApi>, selected: string | null = null, admin: AdminMe | null = reader) {
  const onSelect = vi.fn();
  const session: Session = {
    api: {} as RegistryApi, me: null, notify: vi.fn(), gateway: gateway as GatewayApi, admin,
    traceUrl: "http://localhost:18888/traces/detail/{traceId}", approvals: null
  };
  render(<SessionContext.Provider value={session}><Audit selected={selected} onSelect={onSelect} /></SessionContext.Provider>);
  return { onSelect };
}

describe("Audit", () => {
  it("searches with the filters, lists newest first and loads older pages", async () => {
    const search = vi.fn()
      .mockResolvedValueOnce({ items: [paid, held], next: 41 })
      .mockResolvedValueOnce({ items: [paid], next: null })
      .mockResolvedValueOnce({ items: [held], next: null });
    const { onSelect } = renderAudit({ search });
    expect(await screen.findByText("Approval")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Agent"), { target: { value: "invoice-assistant" } });
    fireEvent.change(screen.getByLabelText("Outcome"), { target: { value: "PermitWithObligations" } });
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    await waitFor(() => expect(search).toHaveBeenCalledTimes(2));
    expect(search.mock.calls[1][0]).toMatchObject({ agent: "invoice-assistant", outcome: "PermitWithObligations", limit: 50 });

    fireEvent.click(await screen.findByLabelText("Decision dec_paid"));
    expect(onSelect).toHaveBeenCalledWith("dec_paid");
  });

  it("shows a decision's stages, its approval with the other decision that used it, the trace link and the chain check", async () => {
    renderAudit({
      decision: vi.fn().mockResolvedValue(held),
      check: vi.fn().mockResolvedValue({ sequence: 41, hashValid: true, linkedToPrevious: true, linkedToNext: true, valid: true }),
      search: vi.fn().mockResolvedValue({ items: [paid, held], next: null })
    }, "dec_held");

    expect(await screen.findByText("ArgumentRules")).toBeInTheDocument();
    expect(screen.getByText("amount > 1000")).toBeInTheDocument();
    expect(screen.getByText("apr_7")).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "dec_paid" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: held.traceId! })).toHaveAttribute("href", `http://localhost:18888/traces/detail/${held.traceId}`);
    expect(await screen.findByRole("status")).toHaveTextContent("Hash matches the record · linked to #40 · #42 links to it");
  });

  it("says so when a record no longer matches its hash", async () => {
    renderAudit({
      decision: vi.fn().mockResolvedValue(held),
      check: vi.fn().mockResolvedValue({ sequence: 41, hashValid: false, linkedToPrevious: true, linkedToNext: null, valid: false }),
      search: vi.fn().mockResolvedValue({ items: [], next: null })
    }, "dec_held");
    expect(await screen.findByRole("status")).toHaveTextContent("Hash does NOT match the record");
  });

  it("is closed to people without the audit.reader role", () => {
    renderAudit({}, null, { ...reader, canReadAudit: false, canOperate: true });
    expect(screen.getByText(/needs the audit.reader role/)).toBeInTheDocument();
  });
});
