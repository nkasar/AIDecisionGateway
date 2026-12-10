import { useState } from "react";
import type { ApprovalsApi } from "../api";
import { Section, Tier, when } from "../components";
import { useSession } from "../context";
import { useAction, useLoad } from "../hooks";
import type { CallApproval, CallApprovalStatus } from "../types";

const FILTERS: { status: CallApprovalStatus | undefined; label: string }[] = [
  { status: "Pending", label: "Waiting" }, { status: "Approved", label: "Approved" }, { status: "Used", label: "Used" },
  { status: "Rejected", label: "Rejected" }, { status: "Expired", label: "Expired" }, { status: undefined, label: "All" }
];

/**
 * Tool calls that wait for a person. Each request shows what the agent wants to do, for whom, with which exact
 * arguments, and why the gateway held it. Approve and Reject follow the server's verdict (separation of duties,
 * the tool's approvers); the server enforces the same rules.
 */
export function CallApprovals({ selected, onSelect, onChanged }: {
  selected: string | null;
  onSelect: (id: string | null) => void;
  onChanged?: () => void;
}) {
  const { approvals } = useSession();
  const [status, setStatus] = useState<CallApprovalStatus | undefined>("Pending");
  const { data, reload } = useLoad(async () => {
    if (!approvals) return [];
    return selected ? [await approvals.get(selected)] : approvals.list(status);
  }, [approvals, status, selected]);

  if (!approvals) return <p className="muted">The approval service is not configured for this portal (approvalsUrl in config.json).</p>;
  if (!data) return <p className="muted">Loading…</p>;
  const refresh = () => { reload(); onChanged?.(); };

  if (selected) {
    return (
      <>
        <p><button className="link" onClick={() => onSelect(null)}>← All call approvals</button></p>
        {data.map(a => <ApprovalCard key={a.id} approval={a} api={approvals} onDone={refresh} />)}
      </>
    );
  }

  return (
    <Section title="Tool calls waiting for a person" actions={
      <div className="filters" role="group" aria-label="Filter by status">
        {FILTERS.map(f => (
          <button key={f.label} className={status === f.status ? "active" : ""} aria-pressed={status === f.status}
            onClick={() => setStatus(f.status)}>{f.label}</button>
        ))}
        <button onClick={refresh} title="Reload">↻</button>
      </div>
    }>
      {data.length === 0 ? <p className="muted">{status === "Pending" ? "Nothing is waiting for approval." : "No requests."}</p>
        : data.map(a => <ApprovalCard key={a.id} approval={a} api={approvals} onDone={refresh} onOpen={() => onSelect(a.id)} />)}
    </Section>
  );
}

export function ApprovalCard({ approval: a, api, onDone, onOpen }: {
  approval: CallApproval;
  api: ApprovalsApi;
  onDone: () => void;
  onOpen?: () => void;
}) {
  const { busy, run } = useAction();
  const { stepUp, admin } = useSession();
  const [note, setNote] = useState("");
  const pending = a.status === "Pending";
  const forUser = a.subject !== a.actors[0];

  return (
    <article className="card approval" aria-label={`Approval ${a.id}`}>
      <div className="card-head">
        <div>
          <span className={`badge call-${a.status}`}>{a.status}</span>{" "}
          <strong>{a.tool}</strong> <Tier tier={a.riskTier} />
        </div>
        <span className="muted small">
          {pending ? <>decide by {when(a.expiresAt)}</> : a.decidedBy ? <>{a.status === "Rejected" ? "rejected" : "approved"} by {a.decidedBy} · {when(a.decidedAt)}</> : null}
          {onOpen && <> · <button className="link" onClick={onOpen}>{a.id}</button></>}
        </span>
      </div>
      <p className="summary">{a.summary}</p>
      <dl className="facts">
        <dt>Agent</dt><dd>{a.agent}{a.agentOwner ? <span className="muted"> (owned by {a.agentOwner})</span> : null}</dd>
        <dt>Acting for</dt><dd>{forUser ? a.subject : <span className="muted">nobody (autonomous agent)</span>}</dd>
        {a.resource && <><dt>Resource</dt><dd>{a.resource}</dd></>}
        <dt>Why it was held</dt>
        <dd><ul className="reasons">{a.reasons.map((r, i) => <li key={i}><code>{r.code}</code> {r.message}</li>)}</ul></dd>
        <dt>Approvers</dt><dd>{a.approvers.join(", ")}</dd>
        <dt>Requested</dt><dd>{when(a.createdAt)} <span className="muted small">decision {admin?.canReadAudit
          ? <a href={`#audit/${encodeURIComponent(a.decisionId)}`}>{a.decisionId}</a> : a.decisionId}</span></dd>
        {a.note && <><dt>Note</dt><dd>{a.note}</dd></>}
        {a.usedAt && <><dt>Used</dt><dd>{when(a.usedAt)}</dd></>}
      </dl>
      <details open={pending}>
        <summary>Exact arguments <span className="muted small">(the approval covers only these: {a.argumentsHash.slice(0, 19)}…)</span></summary>
        <pre className="json">{JSON.stringify(a.arguments, null, 2)}</pre>
      </details>
      {pending && (
        <div className="decide">
          {!a.canDecide && <p className="warn" role="note">{a.whyNot ?? "You can't decide this request."}</p>}
          {a.canDecide && a.stepUpToApprove && <p className="warn" role="note">
            Approving a tier-{a.riskTier} call needs a sign-in with your authenticator code from the last 10 minutes. Rejecting doesn't.</p>}
          <label>Note (optional)
            <textarea value={note} onChange={e => setNote(e.target.value)} disabled={busy || !a.canDecide}
              placeholder="e.g. checked the invoice with treasury" />
          </label>
          <div className="actions">
            {a.canDecide && a.stepUpToApprove && stepUp
              ? <button className="primary" disabled={busy} onClick={stepUp}>Sign in again to approve</button>
              : <button className="primary" disabled={busy || !a.canDecide} title={a.canDecide ? "" : a.whyNot ?? ""}
                  onClick={() => void run("Approved. The agent can now run this exact call once.", () => api.decide(a.id, "approve", note), onDone)}>Approve</button>}
            <button className="danger" disabled={busy || !a.canDecide} title={a.canDecide ? "" : a.whyNot ?? ""}
              onClick={() => void run("Rejected. The call will not run.", () => api.decide(a.id, "reject", note), onDone)}>Reject</button>
          </div>
        </div>
      )}
    </article>
  );
}
