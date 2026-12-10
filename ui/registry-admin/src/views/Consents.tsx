import { useEffect, useMemo, useState, type FormEvent } from "react";
import { ApiError } from "../api";
import { Section, when } from "../components";
import { useSession } from "../context";
import { useAction, useLoad } from "../hooks";
import type { Consent, ConsentableAgent, ConsentKind } from "../types";

const KINDS: { kind: ConsentKind; label: string }[] = [
  { kind: "Standing", label: "Until I revoke it" },
  { kind: "TimeBound", label: "Until a date" },
  { kind: "Task", label: "For one task only" }
];

/** How long a consent lasts, in words. */
export function lasts(c: Consent): string {
  if (c.kind === "Standing") return "until you revoke it";
  if (c.kind === "Task") return `task ${c.task} only, until ${when(c.expiresAt)}`;
  return `until ${when(c.expiresAt)}`;
}

/**
 * The Consent Center (P2.6). Every signed-in person sees which agents act for them, with which tools and until when,
 * allows more and revokes. A link from a refused call (#consent?agent=…&tool=…&task=…) opens the form already filled in.
 * People who can read the audit also review consents per agent.
 */
export function Consents({ request }: { request?: URLSearchParams }) {
  const { gateway, admin, stepUp, notify } = useSession();
  const { data, reload } = useLoad(async () => (gateway ? gateway.myConsents() : null), [gateway]);
  const { busy, run } = useAction();
  const [needsStepUp, setNeedsStepUp] = useState(false);

  // The grant form.
  const asked = useMemo(() => ({
    agent: request?.get("agent") ?? "", tool: request?.get("tool") ?? "", task: request?.get("task") ?? ""
  }), [request]);
  const [agentId, setAgentId] = useState(asked.agent);
  const [tools, setTools] = useState<string[]>(asked.tool ? [asked.tool] : []);
  const [kind, setKind] = useState<ConsentKind>(asked.task ? "Task" : "Standing");
  const [until, setUntil] = useState("");
  const [task, setTask] = useState(asked.task);
  useEffect(() => {
    setAgentId(asked.agent); setTools(asked.tool ? [asked.tool] : []); setTask(asked.task); setKind(asked.task ? "Task" : "Standing");
  }, [asked]);

  // Revoking a whole agent.
  const [revoking, setRevoking] = useState<string | null>(null);
  const [revokeReason, setRevokeReason] = useState("");

  if (!gateway) return <p className="muted">The decision service is not configured for this portal (pdpUrl in config.json).</p>;
  if (!data) return <p className="muted">Loading…</p>;

  const agent: ConsentableAgent | undefined = data.agents.find(a => a.id === agentId);
  const byAgent = new Map<string, Consent[]>();
  for (const c of data.consents) byAgent.set(c.agent, [...(byAgent.get(c.agent) ?? []), c]);
  const toolOf = (agentId: string, toolId: string) => data.agents.find(a => a.id === agentId)?.tools.find(t => t.id === toolId);

  const grant = async (e: FormEvent) => {
    e.preventDefault();
    setNeedsStepUp(false);
    try {
      await gateway.grantConsent({
        agent: agentId, tools, kind,
        expiresAt: kind !== "Standing" && until ? new Date(until).toISOString() : undefined,
        task: kind === "Task" ? task.trim() : undefined
      });
      notify(`${agentId} may now use ${tools.join(", ")} for you.`);
      setTools([]); setUntil("");
      if (asked.agent) window.location.hash = "consent";
      reload();
    } catch (err) {
      if (err instanceof ApiError && err.code === "insufficient_user_authentication") setNeedsStepUp(true);
      notify(err instanceof Error ? err.message : String(err), true);
    }
  };

  return (
    <>
      {asked.agent && (
        <div className="card" role="note">
          <p><strong>{asked.agent}</strong> asked to use <strong>{asked.tool}</strong> for you{asked.task ? <> in task <code>{asked.task}</code></> : null}.
            Allow it below, or ignore this and the call stays refused.</p>
        </div>
      )}

      <Section title="Agents acting for you" actions={<button onClick={reload} title="Reload">↻</button>}>
        {byAgent.size === 0 ? <p className="muted">No agent may act for you. An agent that needs to will ask, and you can allow it here.</p> : (
          [...byAgent.entries()].map(([id, consents]) => (
            <div key={id} className="card" aria-label={`Consents for ${id}`}>
              <div className="row">
                <h3>{id}</h3>
                {revoking === id ? (
                  <form className="inline-form" onSubmit={e => {
                    e.preventDefault();
                    void run(`${id} can no longer act for you; the tokens it holds for you stopped working.`,
                      () => gateway.revokeAgent(id, revokeReason.trim()), () => { setRevoking(null); setRevokeReason(""); reload(); });
                  }}>
                    <input aria-label="Why revoke it" placeholder="Why (optional)" value={revokeReason} onChange={e => setRevokeReason(e.target.value)} />
                    <button className="danger" disabled={busy} type="submit">Revoke everything</button>
                    <button type="button" onClick={() => setRevoking(null)}>Cancel</button>
                  </form>
                ) : <button className="danger" onClick={() => setRevoking(id)}>Revoke agent…</button>}
              </div>
              <table className="grid">
                <thead><tr><th>Tool</th><th>Allowed</th><th>Since</th><th></th><th></th></tr></thead>
                <tbody>
                  {consents.map(c => (
                    <tr key={c.tool} className={c.active ? "" : "muted"}>
                      <td><strong>{c.tool}</strong>{toolOf(id, c.tool) && <span className="muted small"> tier {toolOf(id, c.tool)!.riskTier}</span>}</td>
                      <td>{lasts(c)}</td>
                      <td className="nowrap">{when(c.grantedAt)}</td>
                      <td>{c.active ? <span className="badge out-Permit">active</span> : <span className="badge">ended</span>}</td>
                      <td>
                        <button disabled={busy} onClick={() => void run(`${id} can no longer use ${c.tool} for you.`,
                          () => gateway.revokeConsent(id, c.tool), reload)}>Revoke</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ))
        )}
      </Section>

      <Section title="Allow an agent to act for you">
        {needsStepUp && (
          <div className="card">
            <p className="warn" role="note">Allowing a tier-3 tool (payments, external email) needs a sign-in with your authenticator code from the last 10 minutes.</p>
            {stepUp && <button className="primary" onClick={stepUp}>Sign in again</button>}
          </div>
        )}
        <form onSubmit={e => void grant(e)} aria-label="Allow an agent">
          <div className="form-grid">
            <label>Agent
              <select value={agentId} onChange={e => { setAgentId(e.target.value); setTools([]); }}>
                <option value="">Choose…</option>
                {data.agents.map(a => <option key={a.id} value={a.id}>{a.id}</option>)}
              </select>
            </label>
            {agent && <p className="muted small">{agent.description}</p>}
          </div>
          {agent && (
            <fieldset className="choices">
              <legend>Tools it may use for you</legend>
              {agent.tools.map(t => (
                <label key={t.id} className="check">
                  <input type="checkbox" checked={tools.includes(t.id)}
                    onChange={e => setTools(e.target.checked ? [...tools, t.id] : tools.filter(x => x !== t.id))} />
                  <strong>{t.id}</strong> <span className="muted small">tier {t.riskTier}, {t.sideEffect.toLowerCase()}: {t.description}</span>
                </label>
              ))}
            </fieldset>
          )}
          <fieldset className="choices">
            <legend>For how long</legend>
            {KINDS.map(k => (
              <label key={k.kind} className="check">
                <input type="radio" name="kind" checked={kind === k.kind} onChange={() => setKind(k.kind)} /> {k.label}
              </label>
            ))}
            {kind !== "Standing" && (
              <label>{kind === "Task" ? "Until (optional, at most 24 hours)" : "Until"}
                <input type="datetime-local" value={until} onChange={e => setUntil(e.target.value)} required={kind === "TimeBound"} />
              </label>
            )}
            {kind === "Task" && (
              <label>Task id<input value={task} onChange={e => setTask(e.target.value)} required placeholder="e.g. run-42" /></label>
            )}
          </fieldset>
          <button className="primary" type="submit" disabled={!agentId || tools.length === 0}>Allow</button>
        </form>
      </Section>

      {admin?.canReadAudit && <ConsentReview agents={data.agents.map(a => a.id)} />}
    </>
  );
}

/** For admins (audit.reader): every user's consents for one agent, to review who it acts for. */
function ConsentReview({ agents }: { agents: string[] }) {
  const { gateway } = useSession();
  const [agent, setAgent] = useState(agents[0] ?? "");
  const { data } = useLoad(async () => (gateway && agent ? gateway.consents({ agent }) : []), [gateway, agent]);
  return (
    <Section title="Review consents by agent">
      <label>Agent
        <select aria-label="Review agent" value={agent} onChange={e => setAgent(e.target.value)}>
          {agents.map(a => <option key={a} value={a}>{a}</option>)}
        </select>
      </label>
      {!data?.length ? <p className="muted">Nobody has allowed {agent} to act for them.</p> : (
        <table className="grid">
          <thead><tr><th>User</th><th>Tool</th><th>Allowed</th><th>Since</th><th></th></tr></thead>
          <tbody>
            {data.map(c => (
              <tr key={`${c.user}/${c.tool}`} className={c.active ? "" : "muted"}>
                <td>{c.user}</td><td>{c.tool}</td><td>{lasts(c).replace("you revoke", "they revoke")}</td>
                <td className="nowrap">{when(c.grantedAt)}</td>
                <td>{c.active ? <span className="badge out-Permit">active</span> : <span className="badge">ended</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
}
