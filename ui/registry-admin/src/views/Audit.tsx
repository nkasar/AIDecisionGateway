import { useEffect, useState, type FormEvent } from "react";
import { Section, when } from "../components";
import { useSession } from "../context";
import { useAction, useLoad } from "../hooks";
import { OUTCOMES, type AuditQuery, type AuditRecord, type Outcome } from "../types";

const LABELS: Record<Outcome, string> = {
  Permit: "Permit", PermitWithObligations: "Permit + obligations", Deny: "Deny", RequireApproval: "Approval", RequireStepUp: "Step-up", RequireConsent: "Consent"
};

export function OutcomeBadge({ outcome }: { outcome: Outcome }) {
  return <span className={`badge out-${outcome}`}>{LABELS[outcome] ?? outcome}</span>;
}

/** A datetime-local value (local time) as an ISO instant; empty stays empty. */
const instant = (local?: string) => (local ? new Date(local).toISOString() : undefined);
const agentOf = (r: AuditRecord) => r.actors[0] ?? (r.subject.startsWith("agent:") ? r.subject : "");
const short = (id: string) => id.replace(/^(agent|user):/, "");

/**
 * The decision audit (P2.5): search by agent, user, tool, outcome and time, newest first; open a decision to see each
 * stage, the linked approval, the trace, and whether the record still checks against the hash chain.
 */
export function Audit({ selected, onSelect }: { selected: string | null; onSelect: (id: string | null) => void }) {
  const { gateway, admin } = useSession();
  if (!gateway) return <p className="muted">The decision service is not configured for this portal (pdpUrl in config.json).</p>;
  if (!admin?.canReadAudit) return <p className="muted">Searching the audit needs the audit.reader role.</p>;
  return selected ? <DecisionDetail id={selected} onBack={() => onSelect(null)} onOpen={onSelect} /> : <AuditSearch onOpen={onSelect} />;
}

export function AuditSearch({ onOpen, initial = {} }: { onOpen: (id: string) => void; initial?: AuditQuery }) {
  const { gateway, notify } = useSession();
  const [form, setForm] = useState<AuditQuery>(initial);
  const [query, setQuery] = useState<AuditQuery>(initial);
  const [rows, setRows] = useState<AuditRecord[]>([]);
  const [next, setNext] = useState<number | null>(null);
  const { busy, run } = useAction();

  const load = async (q: AuditQuery, before?: number) => {
    const page = await gateway!.search({ ...q, from: instant(q.from), to: instant(q.to), before, limit: 50 });
    setRows(r => (before ? [...r, ...page.items] : page.items));
    setNext(page.next ?? null);
  };
  useEffect(() => { void load(query).catch(e => { setRows([]); notify(e instanceof Error ? e.message : String(e), true); }); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [query]);

  const set = (k: keyof AuditQuery) => (e: { target: { value: string } }) => setForm(f => ({ ...f, [k]: e.target.value }));
  const submit = (e: FormEvent) => { e.preventDefault(); setQuery({ ...form }); };

  return (
    <Section title="Decision audit" actions={<button onClick={() => setQuery({ ...query })} title="Reload">↻</button>}>
      <form className="audit-filters" onSubmit={submit} aria-label="Search the audit">
        <label>Agent<input value={form.agent ?? ""} onChange={set("agent")} placeholder="invoice-assistant" /></label>
        <label>User<input value={form.user ?? ""} onChange={set("user")} placeholder="alice" /></label>
        <label>Tool<input value={form.tool ?? ""} onChange={set("tool")} placeholder="payments.pay" /></label>
        <label>Outcome
          <select value={form.outcome ?? ""} onChange={set("outcome")}>
            <option value="">Any</option>
            {OUTCOMES.map(o => <option key={o} value={o}>{LABELS[o]}</option>)}
          </select>
        </label>
        <label>From<input type="datetime-local" value={form.from ?? ""} onChange={set("from")} /></label>
        <label>To<input type="datetime-local" value={form.to ?? ""} onChange={set("to")} /></label>
        <div className="actions">
          <button className="primary" type="submit">Search</button>
          <button type="button" onClick={() => { setForm({}); setQuery({}); }}>Clear</button>
        </div>
      </form>
      {rows.length === 0 ? <p className="muted">No decisions match.</p> : (
        <table className="grid clickable">
          <thead><tr><th>When</th><th>Outcome</th><th>Tool</th><th>For</th><th>Agent</th><th>Why</th></tr></thead>
          <tbody>
            {rows.map(r => (
              <tr key={r.decisionId} onClick={() => onOpen(r.decisionId)} tabIndex={0}
                onKeyDown={e => { if (e.key === "Enter") onOpen(r.decisionId); }} aria-label={`Decision ${r.decisionId}`}>
                <td className="nowrap">{when(r.timestamp)}</td>
                <td><OutcomeBadge outcome={r.decision} />{r.kind === "admin" && <> <span className="badge">operator</span></>}{r.kind === "filter" && <> <span className="badge">filter</span></>}</td>
                <td><code>{r.tool}</code>{r.resource && <div className="muted small">{r.resource}</div>}</td>
                <td>{r.subject}</td>
                <td>{short(agentOf(r))}</td>
                <td className="small">{r.reasons[0] ? <><code>{r.reasons[0].code}</code> {r.reasons[0].message}</> : <span className="muted">—</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {next && <p><button disabled={busy} onClick={() => void run("Older decisions loaded.", () => load(query, next))}>Load older</button></p>}
    </Section>
  );
}

export function DecisionDetail({ id, onBack, onOpen }: { id: string; onBack: () => void; onOpen: (id: string) => void }) {
  const { gateway, approvals, traceUrl } = useSession();
  const { data: r } = useLoad(() => gateway!.decision(id), [id]);
  const { data: check } = useLoad(() => gateway!.check(id), [id]);
  const { data: related } = useLoad(async () => (r?.approvalId ? (await gateway!.search({ approvalId: r.approvalId })).items : []), [r?.approvalId]);
  const { busy, run } = useAction();
  const [chain, setChain] = useState<string | null>(null);

  if (!r) return <p className="muted">Loading…</p>;
  const others = (related ?? []).filter(x => x.decisionId !== r.decisionId);
  const link = (traceUrl && r.traceId) ? traceUrl.replace("{traceId}", r.traceId) : null;

  return (
    <>
      <p><button className="link" onClick={onBack}>← Search</button></p>
      <article className="card" aria-label={`Decision ${r.decisionId}`}>
        <div className="card-head">
          <div><OutcomeBadge outcome={r.decision} /> <strong>{r.tool}</strong>{r.kind === "admin" && <> <span className="badge">operator action</span></>}{r.kind === "filter" && <> <span className="badge">filtered objects</span></>}</div>
          <span className="muted small">#{r.sequence} · {when(r.timestamp)} · {r.durationMs.toFixed(1)} ms</span>
        </div>
        <dl className="facts">
          <dt>Decision</dt><dd><code>{r.decisionId}</code></dd>
          <dt>{r.kind === "admin" ? "Operator" : "For"}</dt><dd>{r.subject}</dd>
          {r.actors.length > 0 && <><dt>Agents</dt><dd>{r.actors.join(" ← ")}</dd></>}
          {r.resource && <><dt>Resource</dt><dd>{r.resource}</dd></>}
          {r.shadowDecision && <><dt>Shadow</dt><dd>Enforcement would have given <OutcomeBadge outcome={r.shadowDecision} /></dd></>}
          {r.enforcementPoint && <><dt>Enforced by</dt><dd>{r.enforcementPoint}</dd></>}
          {r.taskId && <><dt>Task</dt><dd>{r.taskId}</dd></>}
          <dt>Arguments</dt><dd><code title={r.argumentsHash}>{r.argumentsHash.slice(0, 23)}…</code> <span className="muted small">(the audit keeps a hash, not the values)</span></dd>
          <dt>Approval</dt>
          <dd>{r.approvalId
            ? <>{approvals ? <a href={`#calls/${encodeURIComponent(r.approvalId)}`}>{r.approvalId}</a> : <code>{r.approvalId}</code>}
                {others.map(o => <div key={o.decisionId} className="small">
                  also in <button className="link" onClick={() => onOpen(o.decisionId)}>{o.decisionId}</button> <OutcomeBadge outcome={o.decision} /> {when(o.timestamp)}
                </div>)}</>
            : <span className="muted">none</span>}</dd>
          <dt>Trace</dt>
          <dd>{r.traceId ? (link ? <a href={link} target="_blank" rel="noreferrer">{r.traceId}</a> : <code>{r.traceId}</code>) : <span className="muted">none</span>}</dd>
          <dt>Hash chain</dt>
          <dd>{check ? <span className={check.valid ? "ok inline" : "warn inline"} role="status">
              {check.hashValid ? "Hash matches the record" : "Hash does NOT match the record"} ·{" "}
              {check.linkedToPrevious ? `linked to #${r.sequence - 1}` : `NOT linked to #${r.sequence - 1}`}
              {check.linkedToNext == null ? " · latest record" : check.linkedToNext ? ` · #${r.sequence + 1} links to it` : ` · #${r.sequence + 1} does NOT link to it`}
            </span> : "…"}{" "}
            <button className="link" disabled={busy} onClick={() => void run("Whole chain checked.", async () => {
              const v = await gateway!.verify();
              setChain(v.valid ? `Whole chain intact: ${v.recordsChecked} records.` : `Chain BROKEN at #${v.firstBrokenSequence}: ${v.message}`);
            })}>Verify the whole chain</button>
            {chain && <div className={chain.includes("BROKEN") ? "warn" : "ok"}>{chain}</div>}
          </dd>
        </dl>

        <h3>Reasons</h3>
        {r.reasons.length === 0 ? <p className="muted">None.</p> :
          <ul className="reasons">{r.reasons.map((x, i) => <li key={i}><code>{x.code}</code> {x.message}{x.source && <span className="muted small"> ({x.source})</span>}</li>)}</ul>}
        {r.obligations.length > 0 && <>
          <h3>Obligations</h3>
          <ul className="reasons">{r.obligations.map((o, i) => <li key={i}><code>{o.type}</code> = {o.value}</li>)}</ul>
        </>}
        {r.stages.length > 0 && <>
          <h3>Stages</h3>
          <table className="grid">
            <thead><tr><th>Stage</th><th>Result</th><th>ms</th><th>Detail</th></tr></thead>
            <tbody>{r.stages.map((s, i) => (
              <tr key={i}><td>{s.stage}</td><td><span className={`badge stage-${s.result}`}>{s.result}</span></td>
                <td>{s.durationMs.toFixed(2)}</td><td className="small">{s.detail}</td></tr>))}
            </tbody>
          </table>
        </>}
      </article>
    </>
  );
}
