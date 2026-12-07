import { canApprove, fourEyesBlock } from "../access";
import { Section, StatusBadge, Tier, when } from "../components";
import { useSession } from "../context";
import { useAction, useLoad } from "../hooks";

/** Everything waiting for an approver: agents and tools under review, and access requests. */
export function Approvals({ open }: { open: (type: "agents" | "tools", id: string) => void }) {
  const { api, me } = useSession();
  const { busy, run } = useAction();
  const { data, reload } = useLoad(async () => {
    const [agents, tools, grants] = await Promise.all([api.agents(), api.tools(), api.grants({ status: "Requested" })]);
    const waiting = (s: string) => s === "PendingReview" || s === "Draft";
    return { agents: agents.filter(a => waiting(a.status)), tools: tools.filter(t => waiting(t.status)), grants };
  }, []);
  const approver = canApprove(me);
  if (!data) return <p className="muted">Loading…</p>;
  const items = [...data.agents.map(a => ({ type: "agents" as const, ...a })), ...data.tools.map(t => ({ type: "tools" as const, ...t }))];

  return (
    <>
      <Section title={`Agents and tools to review (${items.length})`}>
        {items.length === 0 ? <p className="muted">Nothing to review.</p> : (
          <table className="grid clickable">
            <thead><tr><th>Item</th><th>Status</th><th>Tier</th><th>Changed by</th><th>When</th></tr></thead>
            <tbody>
              {items.map(i => (
                <tr key={i.type + i.id} onClick={() => open(i.type, i.id)}>
                  <td>{i.type === "agents" ? "Agent" : "Tool"} <strong>{i.id}</strong></td><td><StatusBadge status={i.status} /></td>
                  <td><Tier tier={i.riskTier} /></td><td>{i.lastChangedBy}</td><td>{when(i.updatedAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>
      <Section title={`Access requests (${data.grants.length})`}>
        {data.grants.length === 0 ? <p className="muted">No open requests.</p> : (
          <table className="grid">
            <thead><tr><th>Agent → Tool</th><th>Reason</th><th>Requested by</th><th>When</th><th></th></tr></thead>
            <tbody>
              {data.grants.map(g => {
                const block = fourEyesBlock(me, g.requestedBy);
                return (
                  <tr key={g.id}>
                    <td><strong>{g.agentId}</strong> → <strong>{g.toolId}</strong></td><td>{g.reason}</td>
                    <td>{g.requestedBy}</td><td>{when(g.requestedAt)}</td>
                    <td className="actions">
                      <button className="primary" disabled={busy || !approver || !!block} title={!approver ? "Needs the registry.approver role." : block ?? ""}
                        onClick={() => void run("Access approved.", () => api.decideGrant(g.id, "approve"), reload)}>Approve</button>
                      <button className="danger" disabled={busy || !approver}
                        onClick={() => void run("Request rejected.", () => api.decideGrant(g.id, "reject"), reload)}>Reject</button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </Section>
    </>
  );
}
