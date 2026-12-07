import { useState, type ReactNode } from "react";
import { canApprove, canEdit, cellState, fourEyesBlock, type CellState } from "../access";
import { ModeBadge, StatusBadge, Tier, when } from "../components";
import { useSession } from "../context";
import { useAction, useLoad } from "../hooks";
import type { Agent, ToolSummary } from "../types";

const SYMBOL: Record<CellState["kind"], string> = { granted: "✓", requested: "…", none: "", blocked: "—" };

/** Home screen: which agent may call which tool, and the place to request, approve or revoke that access. */
export function AccessMatrix() {
  const { api } = useSession();
  const { data, reload, loading } = useLoad(() => api.matrix(), []);
  const [selected, setSelected] = useState<{ agent: string; tool: string } | null>(null);
  if (!data) return <p className="muted">{loading ? "Loading…" : "Could not load the access matrix."}</p>;

  const agent = data.agents.find(a => a.id === selected?.agent);
  const tool = data.tools.find(t => t.id === selected?.tool);
  return (
    <div className="split">
      <div className="matrix-wrap">
        <table className="matrix">
          <thead>
            <tr>
              <th className="corner">Agent \ Tool</th>
              {data.tools.map(t => (
                <th key={t.id} className="tool-head" title={t.description}>
                  <div className="rot">{t.id}</div>
                  <div className="sub"><Tier tier={t.riskTier} /> {t.status !== "Approved" && <StatusBadge status={t.status} />}</div>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {data.agents.map(a => (
              <tr key={a.id}>
                <th className="agent-head" title={a.description}>
                  {a.id} <Tier tier={a.riskTier} /> {a.status !== "Approved" && <StatusBadge status={a.status} />}
                </th>
                {data.tools.map(t => {
                  const s = cellState(a, t, data.grants);
                  const isSel = selected?.agent === a.id && selected?.tool === t.id;
                  return (
                    <td key={t.id} className={`cell cell-${s.kind}${isSel ? " selected" : ""}`}
                      title={s.kind === "blocked" ? s.why : s.kind}
                      aria-label={`${a.id} → ${t.id}: ${s.kind}`}
                      onClick={() => setSelected({ agent: a.id, tool: t.id })}>
                      {SYMBOL[s.kind]}
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
        <p className="legend">
          <span className="cell-granted">✓</span> granted · <span className="cell-requested">…</span> requested ·
          <span className="cell-blocked"> —</span> cannot be granted · empty: no access. Click a cell to change it.
        </p>
      </div>
      {agent && tool && (
        <CellPanel key={`${agent.id}|${tool.id}`} agent={agent} tool={tool} state={cellState(agent, tool, data.grants)} onDone={reload} />
      )}
    </div>
  );
}

function CellPanel({ agent, tool, state, onDone }: { agent: Agent; tool: ToolSummary; state: CellState; onDone: () => void }) {
  const { api, me } = useSession();
  const { busy, run } = useAction();
  const [reason, setReason] = useState("");
  const [expires, setExpires] = useState("");
  const editor = canEdit(me), approver = canApprove(me);

  return (
    <aside className="card panel">
      <h2>{agent.id} → {tool.id}</h2>
      <dl className="facts">
        <dt>Agent</dt><dd><StatusBadge status={agent.status} /> <Tier tier={agent.riskTier} /> {agent.autonomy} · {agent.owner}</dd>
        <dt>Tool</dt><dd><StatusBadge status={tool.status} /> <Tier tier={tool.riskTier} /> <ModeBadge mode={tool.enforcement} /> {tool.sideEffect}</dd>
      </dl>

      {state.kind === "blocked" && <p className="warn">Access cannot be granted: {state.why}.</p>}

      {state.kind === "none" && (
        editor ? (
          <form onSubmit={e => { e.preventDefault(); void run(`Access requested for ${agent.id} → ${tool.id}.`, () => api.requestGrant(agent.id, tool.id, reason || undefined, expires ? new Date(expires).toISOString() : undefined), onDone); }}>
            <label>Why does this agent need the tool?<textarea value={reason} onChange={e => setReason(e.target.value)} required /></label>
            <label>Expires (optional)<input type="date" value={expires} onChange={e => setExpires(e.target.value)} /></label>
            <button className="primary" disabled={busy}>Request access</button>
            <p className="muted">An approver (not you) must approve the request before the agent can call the tool.</p>
          </form>
        ) : <p className="muted">No access. Requesting it needs the registry.editor role.</p>
      )}

      {state.kind === "requested" && (
        <GrantDecision grantReason={state.grant.reason} requestedBy={state.grant.requestedBy} requestedAt={state.grant.requestedAt}>
          {(() => {
            const block = fourEyesBlock(me, state.grant.requestedBy);
            const title = !approver ? "Needs the registry.approver role." : block ?? "";
            return (
              <div className="actions">
                <button className="primary" disabled={busy || !approver || !!block} title={title}
                  onClick={() => void run("Access approved.", () => api.decideGrant(state.grant.id, "approve", reason || undefined), onDone)}>Approve</button>
                <button className="danger" disabled={busy || !approver} title={approver ? "" : "Needs the registry.approver role."}
                  onClick={() => void run("Request rejected.", () => api.decideGrant(state.grant.id, "reject", reason || undefined), onDone)}>Reject</button>
                {block && approver && <p className="muted">{block}</p>}
              </div>
            );
          })()}
          <label>Decision note (optional)<input value={reason} onChange={e => setReason(e.target.value)} /></label>
        </GrantDecision>
      )}

      {state.kind === "granted" && (
        <>
          <dl className="facts">
            <dt>Granted</dt><dd>by {state.grant.decidedBy ?? "manifest"} {when(state.grant.decidedAt)}</dd>
            <dt>Requested</dt><dd>by {state.grant.requestedBy}: {state.grant.reason}</dd>
            {state.grant.expiresAt && (<><dt>Expires</dt><dd>{when(state.grant.expiresAt)}</dd></>)}
          </dl>
          <label>Reason for revoking<input value={reason} onChange={e => setReason(e.target.value)} /></label>
          <button className="danger" disabled={busy || !editor} title={editor ? "Takes effect at the gateway within seconds." : "Needs the registry.editor role."}
            onClick={() => void run("Access revoked.", () => api.decideGrant(state.grant.id, "revoke", reason || undefined), onDone)}>Revoke access</button>
        </>
      )}
    </aside>
  );
}

function GrantDecision({ grantReason, requestedBy, requestedAt, children }: { grantReason?: string | null; requestedBy: string; requestedAt: string; children: ReactNode }) {
  return (
    <div>
      <p><strong>Requested</strong> by {requestedBy}, {when(requestedAt)}</p>
      {grantReason && <blockquote>{grantReason}</blockquote>}
      {children}
    </div>
  );
}
