import { canEdit } from "../access";
import { EventList, ModeBadge, Section, StatusBadge, Tier, VersionList, when } from "../components";
import { useSession } from "../context";
import { useAction, useLoad } from "../hooks";
import { describeStepUp, describeToolLimits } from "../limits";
import type { Tool } from "../types";
import { LifecycleButtons } from "./LifecycleButtons";

export function Tools({ selected, onSelect }: { selected: string | null; onSelect: (id: string | null) => void }) {
  const { api } = useSession();
  const { data, reload } = useLoad(() => api.tools(), []);
  const tool = data?.find(t => t.id === selected) ?? null;
  return (
    <div className="split">
      <Section title="Tools">
        <table className="grid clickable">
          <thead><tr><th>Tool</th><th>Status</th><th>Tier</th><th>Mode</th><th>Side effect</th><th>Agents</th></tr></thead>
          <tbody>
            {data?.map(t => (
              <tr key={t.id} className={t.id === selected ? "selected" : ""} onClick={() => onSelect(t.id)}>
                <td><strong>{t.id}</strong><div className="muted small">{t.owner}</div></td>
                <td><StatusBadge status={t.status} /></td><td><Tier tier={t.riskTier} /></td>
                <td><ModeBadge mode={t.enforcement} /></td><td>{t.sideEffect}</td><td>{t.agents.length}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Section>
      {tool && <ToolDetail key={`${tool.id}@${tool.version}`} tool={tool} onDone={reload} />}
    </div>
  );
}

function ToolDetail({ tool, onDone }: { tool: Tool; onDone: () => void }) {
  const { api, me } = useSession();
  const { busy, run } = useAction();
  const versions = useLoad(() => api.versions("tools", tool.id), [tool.id, tool.version]);
  const events = useLoad(() => api.events({ entityType: "tool", entityId: tool.id, limit: 20 }), [tool.id, tool.version]);
  const editor = canEdit(me);
  const next = tool.enforcement === "Enforce" ? "Shadow" : "Enforce";

  return (
    <aside className="card panel wide">
      <header className="card-head">
        <h2>{tool.id} <StatusBadge status={tool.status} /> <span className="muted">v{tool.version}</span></h2>
        <LifecycleButtons type="tools" item={tool} onDone={onDone} />
      </header>
      <p>{tool.description}</p>
      <dl className="facts">
        <dt>Owner</dt><dd>{tool.owner}</dd>
        <dt>Risk</dt><dd><Tier tier={tool.riskTier} /> {tool.sideEffect}</dd>
        <dt>Enforcement</dt><dd>
          <ModeBadge mode={tool.enforcement} />{" "}
          <button disabled={!editor || busy || tool.status === "Retired"} title={editor ? (next === "Shadow" ? "Shadow mode logs denials but lets calls through; it needs review." : "") : "Needs the registry.editor role."}
            onClick={() => {
              const reason = window.prompt(`Switch ${tool.id} to ${next}: reason`, "");
              if (reason === null) return;
              void run(`${tool.id} switched to ${next}.`, () => api.updateTool(tool, { ...tool.manifest, enforcement: next }, reason || undefined), onDone);
            }}>Switch to {next}</button>
        </dd>
        <dt>Limits</dt><dd>{describeToolLimits(tool.manifest).map(l => <span key={l} className="chip">{l}</span>)}
          {!tool.manifest.limits && <span className="muted small"> (tier defaults)</span>}</dd>
        <dt>Step-up</dt><dd>{describeStepUp(tool.manifest) ?? <span className="muted">none</span>}
          {!tool.manifest.stepUp && describeStepUp(tool.manifest) && <span className="muted small"> (tier default)</span>}</dd>
        <dt>Scopes</dt><dd>{tool.manifest.requiredScopes?.map(s => <code key={s} className="chip">{s}</code>) ?? <span className="muted">none</span>}</dd>
        <dt>Last change</dt><dd>{tool.lastChangedBy}, {when(tool.updatedAt)}</dd>
      </dl>
      <h3>Agents with access ({tool.agents.length})</h3>
      <p>{tool.agents.length ? tool.agents.map(a => <code key={a} className="chip">{a}</code>) : <span className="muted">None.</span>}</p>
      <h3>Manifest</h3>
      <pre className="json">{JSON.stringify(tool.manifest, null, 2)}</pre>
      <h3>Versions</h3><VersionList versions={versions.data} />
      <h3>Recent changes</h3><EventList events={events.data} />
    </aside>
  );
}
