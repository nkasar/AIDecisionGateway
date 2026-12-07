import type { ReactNode } from "react";
import type { Enforcement, Lifecycle, RegistryEvent, Version } from "./types";

export function StatusBadge({ status }: { status: Lifecycle | string }) {
  return <span className={`badge status-${status}`}>{status === "PendingReview" ? "Pending review" : status}</span>;
}

export function ModeBadge({ mode }: { mode: Enforcement }) {
  return <span className={`badge mode-${mode}`}>{mode}</span>;
}

export function Tier({ tier }: { tier: number }) {
  return <span className="tier" title={`Risk tier ${tier}`}>T{tier}</span>;
}

export const when = (iso?: string | null) => (iso ? new Date(iso).toLocaleString() : "");

export function Section({ title, children, actions }: { title: string; children: ReactNode; actions?: ReactNode }) {
  return (
    <section className="card">
      <header className="card-head"><h2>{title}</h2>{actions}</header>
      {children}
    </section>
  );
}

export function VersionList({ versions }: { versions: Version[] | null }) {
  if (!versions?.length) return <p className="muted">No versions.</p>;
  return (
    <table className="grid">
      <thead><tr><th>Version</th><th>By</th><th>When</th><th>Approved by</th><th>Hash</th></tr></thead>
      <tbody>
        {versions.map(v => (
          <tr key={v.version}>
            <td>v{v.version}</td><td>{v.createdBy}</td><td>{when(v.createdAt)}</td>
            <td>{v.approvedBy ?? <span className="muted">not approved</span>}</td>
            <td><code title={v.manifestHash}>{v.manifestHash.replace(/^sha256:/, "").slice(0, 12)}</code></td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function EventList({ events }: { events: RegistryEvent[] | null }) {
  if (!events?.length) return <p className="muted">No changes recorded.</p>;
  return (
    <table className="grid">
      <thead><tr><th>#</th><th>When</th><th>Who</th><th>What</th><th>Item</th><th>Reason</th></tr></thead>
      <tbody>
        {events.map(e => (
          <tr key={e.revision}>
            <td>{e.revision}</td><td>{when(e.at)}</td><td>{e.actor}</td><td><code>{e.action}</code></td>
            <td>{e.entityType} <strong>{e.entityId.length > 30 ? e.entityId.slice(0, 8) + "…" : e.entityId}</strong>{e.version ? ` v${e.version}` : ""}</td>
            <td>{e.reason}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
