import { useState } from "react";
import { when } from "../components";
import { useSession } from "../context";
import { useAction, useLoad } from "../hooks";
import type { AgentBaseline, BaselineView, RiskPause } from "../types";

const number = (n: number, digits = 0) => n.toLocaleString(undefined, { maximumFractionDigits: digits });

/**
 * An agent's risk baseline (P3.6): what the risk signals compare its calls with (new tool, odd hour, burst, high
 * amount), learnt from its permitted calls over the last days. Also its error-storm pauses, which an operator can lift.
 * Shown on the agent's page to people with the audit.reader or gateway.operator role.
 */
export function RiskBaseline({ agent }: { agent: string }) {
  const { gateway, admin } = useSession();
  const view = useLoad(async () => (gateway && admin ? gateway.baseline(agent) : null), [gateway, admin, agent]);
  const pauses = useLoad(async () => (gateway && admin ? (await gateway.pauses()).filter(p => p.agent === agent) : []), [gateway, admin, agent]);
  if (!gateway || !admin) return null;
  return (
    <section aria-label="Risk baseline">
      <h3>Risk baseline <button className="link" onClick={() => { view.reload(); pauses.reload(); }} title="Reload">↻</button></h3>
      {pauses.data && pauses.data.length > 0 && <Pauses pauses={pauses.data} onDone={pauses.reload} />}
      {view.data && <Baseline view={view.data} />}
    </section>
  );
}

function Baseline({ view }: { view: BaselineView }) {
  const { needs, baseline: b } = view;
  const refreshed = view.refreshedAt ? `Worked out ${when(view.refreshedAt)}` : "Not worked out yet";
  if (!b) return (
    <p className="muted">No permitted calls in the last {needs.windowDays} days, so nothing to compare with yet: the new-tool,
      odd-hour and high-amount signals stay quiet, and bursts are measured against a fixed limit. {refreshed}.</p>
  );
  return (
    <>
      {b.ready ? (
        <p className="ok">Ready: {number(b.calls)} permitted calls on {b.activeDays} days, {when(b.from)} to {when(b.to)}.</p>
      ) : (
        <p className="warn" role="note">Still learning: {number(b.calls)} of {number(needs.calls)} calls and {b.activeDays} of {needs.days} days
          so far. Until then, the signals that compare with the baseline stay quiet.</p>
      )}
      <p className="muted small">{refreshed}, from the last {needs.windowDays} days of the audit. Busiest minute (95th percentile): {number(b.peakPerMinute, 1)} calls.</p>
      <Hours hours={b.hours} />
      <Tools baseline={b} />
      {b.amounts.length > 0 && (
        <table className="grid" aria-label="Usual amounts">
          <thead><tr><th>Amounts on</th><th>Calls</th><th>Median</th><th>95th pct</th><th>Largest</th></tr></thead>
          <tbody>
            {b.amounts.map(a => (
              <tr key={a.tool}><td><code>{a.tool}</code></td><td>{number(a.count)}</td><td>{number(a.median, 2)}</td>
                <td>{number(a.p95, 2)}</td><td>{number(a.max, 2)}</td></tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}

/** Calls per hour of the day (UTC): an hour with none is an odd hour for this agent. */
function Hours({ hours }: { hours: number[] }) {
  const top = Math.max(1, ...hours);
  return (
    <figure className="hours" aria-label="Calls by hour of day (UTC)">
      <div className="bars">
        {hours.map((n, h) => (
          <div key={h} className={n ? "bar" : "bar none"} style={{ height: n ? `${Math.max(4, (n / top) * 100)}%` : "3px" }}
            title={`${String(h).padStart(2, "0")}:00 UTC: ${n ? `${number(n)} calls` : "no calls (odd hour)"}`} />
        ))}
      </div>
      <figcaption className="muted small">
        <span>00</span><span>06</span><span>12</span><span>18</span><span>23 UTC</span>
      </figcaption>
    </figure>
  );
}

function Tools({ baseline: b }: { baseline: AgentBaseline }) {
  if (!b.tools.length) return null;
  return (
    <table className="grid" aria-label="Usual tools">
      <thead><tr><th>Tool</th><th>Calls</th><th>Share</th></tr></thead>
      <tbody>
        {b.tools.map(t => (
          <tr key={t.tool}><td><code>{t.tool}</code></td><td>{number(t.calls)}</td>
            <td>{b.calls ? `${number((t.calls / b.calls) * 100)}%` : ""}</td></tr>
        ))}
      </tbody>
    </table>
  );
}

/** Pauses after an error storm: an operator, signed in with the authenticator code recently, can lift one early. */
function Pauses({ pauses, onDone }: { pauses: RiskPause[]; onDone: () => void }) {
  const { gateway, admin, stepUp } = useSession();
  const { busy, run } = useAction();
  const [lifting, setLifting] = useState<string | null>(null);
  const [reason, setReason] = useState("");
  const canLift = !!admin?.canOperate && !admin.stepUpToOperate;
  return (
    <>
      <p className="warn" role="note">Paused after an error storm: its calls for {pauses.length === 1 ? "this user are" : "these users are"} refused until the pause ends.</p>
      {admin?.canOperate && admin.stepUpToOperate && stepUp && (
        <p><button onClick={stepUp}>Sign in again to lift a pause</button></p>
      )}
      <table className="grid" aria-label="Pauses">
        <thead><tr><th>For</th><th>Why</th><th>Until</th><th></th></tr></thead>
        <tbody>
          {pauses.map(p => (
            <tr key={p.subject}>
              <td>{p.subject}</td><td>{p.reason}</td><td className="nowrap">{when(p.until)}</td>
              <td>
                {lifting === p.subject ? (
                  <form className="inline-form" onSubmit={e => {
                    e.preventDefault();
                    void run(`Pause lifted: ${p.agent} can call tools for ${p.subject} again.`,
                      () => gateway!.liftPause(p.agent, p.subject, reason.trim() || undefined),
                      () => { setLifting(null); setReason(""); onDone(); });
                  }}>
                    <input aria-label="Why lift it" placeholder="Why (optional)" value={reason} onChange={e => setReason(e.target.value)} />
                    <button className="primary" disabled={busy} type="submit">Lift</button>
                    <button type="button" onClick={() => setLifting(null)}>Cancel</button>
                  </form>
                ) : admin?.canOperate && (
                  <button disabled={!canLift || busy} onClick={() => setLifting(p.subject)} title={canLift ? "" : "Sign in again first"}>Lift…</button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}
