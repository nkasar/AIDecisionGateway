import { useEffect, useMemo, useState } from "react";
import type { User, UserManager } from "oidc-client-ts";
import { ApprovalsApi, GatewayApi, RegistryApi } from "./api";
import { signInAgain } from "./auth";
import { SessionContext, type Session } from "./context";
import type { AdminMe, Me } from "./types";
import { AccessMatrix } from "./views/AccessMatrix";
import { Agents } from "./views/Agents";
import { Approvals } from "./views/Approvals";
import { Audit } from "./views/Audit";
import { CallApprovals } from "./views/CallApprovals";
import { ChangeLog } from "./views/ChangeLog";
import { Consents } from "./views/Consents";
import { KillSwitch } from "./views/KillSwitch";
import { Tools } from "./views/Tools";

type Tab = "consent" | "calls" | "audit" | "killswitch" | "matrix" | "agents" | "tools" | "approvals" | "log";
/** One portal (P2.5): your consents (P2.6), approvals, then operations (audit, kill switch), then the registry. */
const TABS: { id: Tab; label: string; group: "Me" | "Approvals" | "Operations" | "Registry" }[] = [
  { id: "consent", label: "My consents", group: "Me" },
  { id: "calls", label: "Call approvals", group: "Approvals" },
  { id: "audit", label: "Audit", group: "Operations" }, { id: "killswitch", label: "Kill switch", group: "Operations" },
  { id: "matrix", label: "Access matrix", group: "Registry" }, { id: "agents", label: "Agents", group: "Registry" },
  { id: "tools", label: "Tools", group: "Registry" }, { id: "approvals", label: "Registry reviews", group: "Registry" },
  { id: "log", label: "Change log", group: "Registry" }
];

/** How often the portal checks for new calls waiting for the signed-in approver. */
const BADGE_POLL_MS = 15000;

/**
 * The screen and selected item live in the URL hash (#agents/support-copilot), so links and Back work. A query after
 * the screen carries a request into it: #consent?agent=support-copilot&tool=kb.search (the link in a RequireConsent answer).
 */
function readHash(): { tab: Tab; id: string | null; query: URLSearchParams } {
  const [path, search = ""] = window.location.hash.replace(/^#\/?/, "").split("?");
  const [tab, ...rest] = path.split("/");
  return {
    tab: (TABS.some(t => t.id === tab) ? tab : "matrix") as Tab,
    id: rest.length ? decodeURIComponent(rest.join("/")) : null,
    query: new URLSearchParams(search)
  };
}

export function App({ users, user, apiUrl, approvalsUrl, pdpUrl, traceUrl }: {
  users: UserManager; user: User; apiUrl: string; approvalsUrl?: string; pdpUrl?: string; traceUrl?: string;
}) {
  const [route, setRoute] = useState(readHash);
  const [waiting, setWaiting] = useState<number | null>(null);
  const [me, setMe] = useState<Me | null>(null);
  const [admin, setAdmin] = useState<AdminMe | null>(null);
  const [status, setStatus] = useState<{ text: string; error: boolean } | null>(null);

  useEffect(() => {
    const onHash = () => { setRoute(readHash()); setStatus(null); };
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  const session = useMemo<Session>(() => {
    const token = async () => (await users.getUser())?.access_token ?? user.access_token;
    return {
      api: new RegistryApi(apiUrl, token),
      approvals: approvalsUrl ? new ApprovalsApi(approvalsUrl, token) : null,
      gateway: pdpUrl ? new GatewayApi(pdpUrl, token) : null,
      admin,
      traceUrl,
      me,
      notify: (text, error = false) => setStatus({ text, error }),
      stepUp: () => void signInAgain(users)
    };
  }, [apiUrl, approvalsUrl, pdpUrl, traceUrl, users, user, me, admin]);

  // Badge: calls this person could decide now. People without the approver role just see no badge.
  const refreshBadge = useMemo(() => () => {
    session.approvals?.list("Pending").then(list => setWaiting(list.filter(a => a.canDecide).length)).catch(() => setWaiting(null));
  }, [session.approvals]);
  useEffect(() => {
    refreshBadge();
    const timer = window.setInterval(refreshBadge, BADGE_POLL_MS);
    return () => window.clearInterval(timer);
  }, [refreshBadge]);

  // What this person may do with the audit and kill switches. Without either role the PDP refuses: those tabs stay hidden.
  useEffect(() => {
    if (!pdpUrl) return;
    new GatewayApi(pdpUrl, async () => (await users.getUser())?.access_token ?? user.access_token).me().then(setAdmin).catch(() => setAdmin(null));
  }, [pdpUrl, users, user]);

  useEffect(() => {
    session.api.me().then(setMe).catch(e => setStatus({ text: e.message, error: true }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.api]);

  const go = (tab: Tab, id?: string | null) => { window.location.hash = id ? `${tab}/${encodeURIComponent(id)}` : tab; };

  return (
    <SessionContext.Provider value={session}>
      <header className="top">
        <h1>Gateway Admin</h1>
        <nav>
          {TABS.filter(t => (t.id !== "consent" || session.gateway) && (t.id !== "calls" || session.approvals) && (t.group !== "Operations" || admin) &&
              (t.id !== "audit" || admin?.canReadAudit)).map((t, i, shown) => (
            <a key={t.id} href={`#${t.id}`} className={[route.tab === t.id ? "active" : "", i > 0 && shown[i - 1].group !== t.group ? "group-start" : ""].join(" ").trim()}>
              {t.label}
              {t.id === "calls" && !!waiting && <span className="count" aria-label={`${waiting} waiting for you`}>{waiting}</span>}
            </a>
          ))}
        </nav>
        <div className="who">
          <span title={me?.roles.join(", ")}>{me?.actor ?? "…"}</span>
          {(me?.tenant ?? admin?.tenant) && <span className="tenant" title="Your tenant: everything here is this tenant's">{me?.tenant ?? admin?.tenant}</span>}
          <span className="muted small">{[...new Set([...(me?.roles ?? []), ...(admin?.roles ?? [])])].map(r => r.replace("registry.", "")).join(" · ")}</span>
          <button onClick={() => void users.signoutRedirect()}>Sign out</button>
        </div>
      </header>
      {status && (
        <div className={`status ${status.error ? "error" : ""}`} role={status.error ? "alert" : "status"}>
          {status.text}<button className="link" onClick={() => setStatus(null)} aria-label="Dismiss">×</button>
        </div>
      )}
      <main>
        {route.tab === "consent" && <Consents request={route.query} />}
        {route.tab === "audit" && <Audit selected={route.id} onSelect={id => go("audit", id)} />}
        {route.tab === "killswitch" && <KillSwitch onOpenAudit={id => go("audit", id)} />}
        {route.tab === "calls" && <CallApprovals selected={route.id} onSelect={id => go("calls", id)} onChanged={refreshBadge} />}
        {route.tab === "matrix" && <AccessMatrix />}
        {route.tab === "agents" && <Agents selected={route.id} onSelect={id => go("agents", id)} />}
        {route.tab === "tools" && <Tools selected={route.id} onSelect={id => go("tools", id)} />}
        {route.tab === "approvals" && <Approvals open={(type, id) => go(type, id)} />}
        {route.tab === "log" && <ChangeLog />}
      </main>
    </SessionContext.Provider>
  );
}
