import { useEffect, useMemo, useState } from "react";
import type { User, UserManager } from "oidc-client-ts";
import { ApprovalsApi, RegistryApi } from "./api";
import { signInAgain } from "./auth";
import { SessionContext, type Session } from "./context";
import type { Me } from "./types";
import { AccessMatrix } from "./views/AccessMatrix";
import { Agents } from "./views/Agents";
import { Approvals } from "./views/Approvals";
import { CallApprovals } from "./views/CallApprovals";
import { ChangeLog } from "./views/ChangeLog";
import { Tools } from "./views/Tools";

type Tab = "calls" | "matrix" | "agents" | "tools" | "approvals" | "log";
const TABS: { id: Tab; label: string }[] = [
  { id: "calls", label: "Call approvals" }, { id: "matrix", label: "Access matrix" }, { id: "agents", label: "Agents" },
  { id: "tools", label: "Tools" }, { id: "approvals", label: "Registry reviews" }, { id: "log", label: "Change log" }
];

/** How often the portal checks for new calls waiting for the signed-in approver. */
const BADGE_POLL_MS = 15000;

/** The screen and selected item live in the URL hash (#agents/support-copilot), so links and Back work. */
function readHash(): { tab: Tab; id: string | null } {
  const [tab, ...rest] = window.location.hash.replace(/^#\/?/, "").split("/");
  return { tab: (TABS.some(t => t.id === tab) ? tab : "matrix") as Tab, id: rest.length ? decodeURIComponent(rest.join("/")) : null };
}

export function App({ users, user, apiUrl, approvalsUrl }: { users: UserManager; user: User; apiUrl: string; approvalsUrl?: string }) {
  const [route, setRoute] = useState(readHash);
  const [waiting, setWaiting] = useState<number | null>(null);
  const [me, setMe] = useState<Me | null>(null);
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
      me,
      notify: (text, error = false) => setStatus({ text, error }),
      stepUp: () => void signInAgain(users)
    };
  }, [apiUrl, approvalsUrl, users, user, me]);

  // Badge: calls this person could decide now. People without the approver role just see no badge.
  const refreshBadge = useMemo(() => () => {
    session.approvals?.list("Pending").then(list => setWaiting(list.filter(a => a.canDecide).length)).catch(() => setWaiting(null));
  }, [session.approvals]);
  useEffect(() => {
    refreshBadge();
    const timer = window.setInterval(refreshBadge, BADGE_POLL_MS);
    return () => window.clearInterval(timer);
  }, [refreshBadge]);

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
          {TABS.filter(t => t.id !== "calls" || session.approvals).map(t => (
            <a key={t.id} href={`#${t.id}`} className={route.tab === t.id ? "active" : ""}>
              {t.label}
              {t.id === "calls" && !!waiting && <span className="count" aria-label={`${waiting} waiting for you`}>{waiting}</span>}
            </a>
          ))}
        </nav>
        <div className="who">
          <span title={me?.roles.join(", ")}>{me?.actor ?? "…"}</span>
          <span className="muted small">{me?.roles.map(r => r.replace("registry.", "")).join(" · ")}</span>
          <button onClick={() => void users.signoutRedirect()}>Sign out</button>
        </div>
      </header>
      {status && (
        <div className={`status ${status.error ? "error" : ""}`} role={status.error ? "alert" : "status"}>
          {status.text}<button className="link" onClick={() => setStatus(null)} aria-label="Dismiss">×</button>
        </div>
      )}
      <main>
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
