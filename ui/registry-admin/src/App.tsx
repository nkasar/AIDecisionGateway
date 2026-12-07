import { useEffect, useMemo, useState } from "react";
import type { User, UserManager } from "oidc-client-ts";
import { RegistryApi } from "./api";
import { SessionContext, type Session } from "./context";
import type { Me } from "./types";
import { AccessMatrix } from "./views/AccessMatrix";
import { Agents } from "./views/Agents";
import { Approvals } from "./views/Approvals";
import { ChangeLog } from "./views/ChangeLog";
import { Tools } from "./views/Tools";

type Tab = "matrix" | "agents" | "tools" | "approvals" | "log";
const TABS: { id: Tab; label: string }[] = [
  { id: "matrix", label: "Access matrix" }, { id: "agents", label: "Agents" }, { id: "tools", label: "Tools" },
  { id: "approvals", label: "Approvals" }, { id: "log", label: "Change log" }
];

/** The screen and selected item live in the URL hash (#agents/support-copilot), so links and Back work. */
function readHash(): { tab: Tab; id: string | null } {
  const [tab, ...rest] = window.location.hash.replace(/^#\/?/, "").split("/");
  return { tab: (TABS.some(t => t.id === tab) ? tab : "matrix") as Tab, id: rest.length ? decodeURIComponent(rest.join("/")) : null };
}

export function App({ users, user, apiUrl }: { users: UserManager; user: User; apiUrl: string }) {
  const [route, setRoute] = useState(readHash);
  const [me, setMe] = useState<Me | null>(null);
  const [status, setStatus] = useState<{ text: string; error: boolean } | null>(null);

  useEffect(() => {
    const onHash = () => { setRoute(readHash()); setStatus(null); };
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  const session = useMemo<Session>(() => ({
    api: new RegistryApi(apiUrl, async () => (await users.getUser())?.access_token ?? user.access_token),
    me,
    notify: (text, error = false) => setStatus({ text, error })
  }), [apiUrl, users, user, me]);

  useEffect(() => {
    session.api.me().then(setMe).catch(e => setStatus({ text: e.message, error: true }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.api]);

  const go = (tab: Tab, id?: string | null) => { window.location.hash = id ? `${tab}/${encodeURIComponent(id)}` : tab; };

  return (
    <SessionContext.Provider value={session}>
      <header className="top">
        <h1>Agent Registry</h1>
        <nav>
          {TABS.map(t => <a key={t.id} href={`#${t.id}`} className={route.tab === t.id ? "active" : ""}>{t.label}</a>)}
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
        {route.tab === "matrix" && <AccessMatrix />}
        {route.tab === "agents" && <Agents selected={route.id} onSelect={id => go("agents", id)} />}
        {route.tab === "tools" && <Tools selected={route.id} onSelect={id => go("tools", id)} />}
        {route.tab === "approvals" && <Approvals open={(type, id) => go(type, id)} />}
        {route.tab === "log" && <ChangeLog />}
      </main>
    </SessionContext.Provider>
  );
}
