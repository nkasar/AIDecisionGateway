import { useState, type FormEvent } from "react";
import { Section, when } from "../components";
import { useSession } from "../context";
import { useAction, useLoad } from "../hooks";
import type { KillSwitch as Switch, KillSwitchScope } from "../types";

const SCOPES: { scope: KillSwitchScope; label: string; hint: string }[] = [
  { scope: "Agent", label: "One agent", hint: "e.g. support-copilot" },
  { scope: "Tool", label: "One tool", hint: "e.g. payments.pay" },
  { scope: "Tenant", label: "One tenant", hint: "e.g. contoso" },
  { scope: "Global", label: "Everything", hint: "" }
];

/**
 * Kill switches (P2.5): stop an agent, a tool, a tenant or everything at once, with a reason. Every decision checks the
 * switches first. Engaging and releasing need the gateway.operator role and a recent sign-in with the authenticator
 * code; both are written to the decision audit.
 */
export function KillSwitch({ onOpenAudit }: { onOpenAudit?: (id: string) => void }) {
  const { gateway, admin, stepUp } = useSession();
  const { data: active, reload } = useLoad(async () => (gateway && admin ? gateway.switches() : []), [gateway, admin]);
  const { data: history, reload: reloadHistory } = useLoad(async () =>
    gateway && admin?.canReadAudit ? (await gateway.search({ tool: "gateway.killswitch", limit: 20 })).items : [], [gateway, admin]);
  const { busy, run } = useAction();
  const [scope, setScope] = useState<KillSwitchScope>("Agent");
  const [target, setTarget] = useState("");
  const [reason, setReason] = useState("");
  /** The switch whose release form is open, by scope and target (rows are reloaded, so not by object). */
  const [releasing, setReleasing] = useState<string | null>(null);
  const key = (s: Switch) => `${s.scope}:${s.target}`;
  const [releaseReason, setReleaseReason] = useState("");

  if (!gateway) return <p className="muted">The decision service is not configured for this portal (pdpUrl in config.json).</p>;
  if (!admin) return <p className="muted">Kill switches need the gateway.operator or audit.reader role.</p>;
  const canChange = admin.canOperate && !admin.stepUpToOperate;
  const refresh = () => { reload(); reloadHistory(); };

  const engage = (e: FormEvent) => {
    e.preventDefault();
    const what = scope === "Global" ? "every call" : `${scope.toLowerCase()} ${target.trim()}`;
    void run(`Kill switch engaged: ${what} is stopped.`, () => gateway.engage(scope, target.trim(), reason.trim()), () => {
      setTarget(""); setReason(""); refresh();
    });
  };

  return (
    <>
      {admin.canOperate && admin.stepUpToOperate && (
        <div className="card">
          <p className="warn" role="note">Changing a kill switch needs a sign-in with your authenticator code from the last 10 minutes.</p>
          {stepUp && <button className="primary" onClick={stepUp}>Sign in again to change switches</button>}
        </div>
      )}
      <Section title="Engaged kill switches" actions={<button onClick={refresh} title="Reload">↻</button>}>
        {!active?.length ? <p className="ok">No kill switch is engaged: calls are decided as usual.</p> : (
          <table className="grid">
            <thead><tr><th>Stops</th><th>Why</th><th>By</th><th>Since</th><th></th></tr></thead>
            <tbody>
              {active.map(s => (
                <tr key={`${s.scope}:${s.target}`}>
                  <td><span className="badge out-Deny">{s.scope}</span> <strong>{s.scope === "Global" ? "everything" : s.target}</strong></td>
                  <td>{s.reason}</td><td>{s.activatedBy}</td><td className="nowrap">{when(s.activatedAt)}</td>
                  <td>
                    {releasing === key(s) ? (
                      <form className="inline-form" onSubmit={e => {
                        e.preventDefault();
                        void run(`Released: ${s.scope === "Global" ? "every call" : s.target} is decided as usual again.`,
                          () => gateway.release(s.scope, s.target, releaseReason.trim() || undefined),
                          () => { setReleasing(null); setReleaseReason(""); refresh(); });
                      }}>
                        <input aria-label="Why release it" placeholder="Why (optional)" value={releaseReason} onChange={e => setReleaseReason(e.target.value)} />
                        <button className="primary" disabled={busy} type="submit">Release</button>
                        <button type="button" onClick={() => setReleasing(null)}>Cancel</button>
                      </form>
                    ) : admin.canOperate && (
                      <button disabled={!canChange || busy} onClick={() => setReleasing(key(s))}
                        title={canChange ? "" : "Sign in again first"}>Release…</button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>

      {admin.canOperate && (
        <Section title="Engage a kill switch">
          <form onSubmit={engage} aria-label="Engage a kill switch">
            <div className="form-grid">
              <label>Stop
                <select value={scope} onChange={e => setScope(e.target.value as KillSwitchScope)} disabled={!canChange}>
                  {SCOPES.map(s => <option key={s.scope} value={s.scope}>{s.label}</option>)}
                </select>
              </label>
              {scope !== "Global" && (
                <label>Which
                  <input value={target} onChange={e => setTarget(e.target.value)} placeholder={SCOPES.find(s => s.scope === scope)!.hint}
                    required disabled={!canChange} />
                </label>
              )}
            </div>
            <label>Why (recorded in the audit)
              <input value={reason} onChange={e => setReason(e.target.value)} placeholder="e.g. incident 42: agent looping on refunds"
                required disabled={!canChange} />
            </label>
            {scope === "Global" && <p className="warn" role="note">This stops every agent's every call until it is released.</p>}
            <div className="actions">
              <button className="danger" type="submit" disabled={!canChange || busy}>Engage</button>
            </div>
          </form>
        </Section>
      )}

      {admin.canReadAudit && (
        <Section title="Recent kill-switch actions">
          {!history?.length ? <p className="muted">None recorded.</p> : (
            <table className="grid clickable">
              <thead><tr><th>When</th><th>Action</th><th>Target</th><th>By</th><th>Why</th></tr></thead>
              <tbody>
                {history.map(h => (
                  <tr key={h.decisionId} onClick={() => onOpenAudit?.(h.decisionId)}>
                    <td className="nowrap">{when(h.timestamp)}</td>
                    <td>{h.decision === "Deny" ? <span className="badge out-Deny">engaged</span> : <span className="badge out-Permit">released</span>}</td>
                    <td>{h.resource}</td><td>{h.subject}</td><td>{h.reasons[0]?.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Section>
      )}
    </>
  );
}
