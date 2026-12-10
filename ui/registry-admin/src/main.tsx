import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import type { User, UserManager } from "oidc-client-ts";
import { App } from "./App";
import { createUserManager, currentUser, loadConfig, signIn, type Config } from "./auth";
import "./styles.css";

function Root() {
  const [state, setState] = useState<{ config: Config; users: UserManager; user: User | null } | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    (async () => {
      const config = await loadConfig();
      const users = createUserManager(config);
      setState({ config, users, user: await currentUser(users) });
    })().catch(e => setError(e instanceof Error ? e.message : String(e)));
  }, []);

  if (error) return <div className="signin"><h1>Gateway Admin</h1><p className="warn">Sign-in failed: {error}</p><button onClick={() => (window.location.href = "/")}>Try again</button></div>;
  if (!state) return <div className="signin"><p className="muted">Loading…</p></div>;
  if (!state.user) {
    return (
      <div className="signin">
        <h1>Gateway Admin</h1>
        <p>Choose which AI agents may act for you, approve the tool calls that wait for a person, search what the gateway decided, stop an agent at once, and control which AI agents may call which tools.</p>
        <button className="primary" onClick={() => void signIn(state.users)}>Sign in</button>
      </div>
    );
  }
  return <App users={state.users} user={state.user} apiUrl={state.config.apiUrl} approvalsUrl={state.config.approvalsUrl}
    pdpUrl={state.config.pdpUrl} traceUrl={state.config.traceUrl} />;
}

createRoot(document.getElementById("root")!).render(<StrictMode><Root /></StrictMode>);
