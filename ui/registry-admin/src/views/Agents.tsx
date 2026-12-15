import { useState } from "react";
import { canEdit } from "../access";
import { EventList, ModeBadge, Section, StatusBadge, Tier, VersionList, when } from "../components";
import { useSession } from "../context";
import { useAction, useLoad } from "../hooks";
import { AGENT_LIMIT_FIELDS, agentLimitsForm, toAgentLimits } from "../limits";
import type { Agent } from "../types";
import { LifecycleButtons } from "./LifecycleButtons";
import { RiskBaseline } from "./RiskBaseline";

export function Agents({ selected, onSelect }: { selected: string | null; onSelect: (id: string | null) => void }) {
  const { api } = useSession();
  const { data, reload } = useLoad(() => api.agents(), []);
  const agent = data?.find(a => a.id === selected) ?? null;
  return (
    <div className="split">
      <Section title="Agents">
        <table className="grid clickable">
          <thead><tr><th>Agent</th><th>Status</th><th>Tier</th><th>Mode</th><th>Autonomy</th><th>Tools</th></tr></thead>
          <tbody>
            {data?.map(a => (
              <tr key={a.id} className={a.id === selected ? "selected" : ""} onClick={() => onSelect(a.id)}>
                <td><strong>{a.id}</strong><div className="muted small">{a.owner}</div></td>
                <td><StatusBadge status={a.status} /></td><td><Tier tier={a.riskTier} /></td>
                <td><ModeBadge mode={a.enforcement} /></td><td>{a.autonomy}</td><td>{a.tools.length}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Section>
      {agent && <AgentDetail key={`${agent.id}@${agent.version}`} agent={agent} onDone={reload} />}
    </div>
  );
}

function AgentDetail({ agent, onDone }: { agent: Agent; onDone: () => void }) {
  const { api, me } = useSession();
  const { busy, run } = useAction();
  const [form, setForm] = useState({ description: agent.description, owner: agent.owner, autonomy: agent.autonomy,
    riskTier: agent.riskTier, enforcement: agent.enforcement, reviewBy: agent.reviewBy ?? "", reason: "",
    maxClassification: agent.maxClassification ?? "", requireDpop: agent.requireDpop == null ? "" : String(agent.requireDpop) });
  const [limits, setLimits] = useState(() => agentLimitsForm(agent.limits));
  const versions = useLoad(() => api.versions("agents", agent.id), [agent.id, agent.version]);
  const events = useLoad(() => api.events({ entityType: "agent", entityId: agent.id, limit: 20 }), [agent.id, agent.version]);
  const editor = canEdit(me);
  const set = <K extends keyof typeof form>(k: K, v: (typeof form)[K]) => setForm(f => ({ ...f, [k]: v }));

  return (
    <aside className="card panel wide">
      <header className="card-head">
        <h2>{agent.id} <StatusBadge status={agent.status} /> <span className="muted">v{agent.version}</span></h2>
        <LifecycleButtons type="agents" item={agent} onDone={onDone} />
      </header>
      <p className="muted small">Last changed by {agent.lastChangedBy}, {when(agent.updatedAt)}</p>

      <form className="form-grid" onSubmit={e => {
        e.preventDefault();
        const { reason, reviewBy, maxClassification, requireDpop, ...rest } = form;
        void run(`${agent.id} saved.`, () => api.updateAgent(agent, {
          ...rest, reviewBy: reviewBy || null, limits: toAgentLimits(limits),
          maxClassification: (maxClassification || null) as Agent["maxClassification"],
          requireDpop: requireDpop === "" ? null : requireDpop === "true"
        }, reason || undefined), onDone);
      }}>
        <fieldset disabled={!editor || busy || agent.status === "Retired"}>
          <label>Description<input value={form.description} onChange={e => set("description", e.target.value)} /></label>
          <label>Owner<input value={form.owner} onChange={e => set("owner", e.target.value)} /></label>
          <label>Autonomy<select value={form.autonomy} onChange={e => set("autonomy", e.target.value as Agent["autonomy"])}>
            <option>Delegated</option><option>Autonomous</option></select></label>
          <label>Risk tier<select value={form.riskTier} onChange={e => set("riskTier", Number(e.target.value))}>
            {[0, 1, 2, 3].map(t => <option key={t} value={t}>{t}</option>)}</select></label>
          <label>Enforcement<select value={form.enforcement} onChange={e => set("enforcement", e.target.value as Agent["enforcement"])}>
            <option>Enforce</option><option>Shadow</option></select></label>
          <label>Review by<input type="date" value={form.reviewBy} onChange={e => set("reviewBy", e.target.value)} /></label>
          <label>Data up to<select value={form.maxClassification} onChange={e => set("maxClassification", e.target.value)}>
            <option value="">No ceiling</option>
            {["Public", "Internal", "Confidential", "Restricted"].map(c => <option key={c}>{c}</option>)}</select></label>
          <label>DPoP-bound tokens<select value={form.requireDpop} onChange={e => set("requireDpop", e.target.value)}>
            <option value="">{`Default (${form.riskTier >= 2 ? "required" : "not required"} at tier ${form.riskTier})`}</option>
            <option value="true">Required</option><option value="false">Not required</option></select></label>
          <fieldset className="span2 limits" aria-label="Limits">
            <legend>Limits across all tools <span className="muted small">(blank: no limit)</span></legend>
            {AGENT_LIMIT_FIELDS.map(f => (
              <label key={f.key}>{f.label}<input type="number" min="0" step={f.step} value={limits[f.key]}
                onChange={e => setLimits(l => ({ ...l, [f.key]: e.target.value }))} /></label>))}
          </fieldset>
          <label className="span2">Reason for change<input value={form.reason} onChange={e => set("reason", e.target.value)} /></label>
          <div className="span2">
            <button className="primary">Save</button>
            <span className="muted small"> Raising the tier, autonomy, moving to Shadow, raising or removing a limit or the data ceiling, or no longer requiring DPoP sends the agent back for review.</span>
          </div>
        </fieldset>
      </form>

      <h3>Tools ({agent.tools.length})</h3>
      <p>{agent.tools.length ? agent.tools.map(t => <code key={t} className="chip">{t}</code>) : <span className="muted">None granted.</span>}</p>
      <RiskBaseline agent={agent.id} />
      <h3>Versions</h3><VersionList versions={versions.data} />
      <h3>Recent changes</h3><EventList events={events.data} />
    </aside>
  );
}
