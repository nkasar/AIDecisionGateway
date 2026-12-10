import { UserManager, WebStorageStateStore, type User } from "oidc-client-ts";

/** Runtime settings from /config.json. approvalsUrl is optional: without it the call-approvals inbox is hidden. */
export interface Config { authority: string; clientId: string; apiUrl: string; approvalsUrl?: string }

export async function loadConfig(): Promise<Config> {
  const resp = await fetch("/config.json", { cache: "no-store" });
  return resp.json();
}

/** Keycloak sign-in: authorization code + PKCE (public client, no secret in the browser). */
export function createUserManager(config: Config): UserManager {
  return new UserManager({
    authority: config.authority,
    client_id: config.clientId,
    redirect_uri: window.location.origin + "/",
    post_logout_redirect_uri: window.location.origin + "/",
    response_type: "code",
    scope: "openid",
    automaticSilentRenew: false,
    // Session storage: the token is gone when the tab closes.
    userStore: new WebStorageStateStore({ store: window.sessionStorage })
  });
}

/** Finishes a sign-in redirect if this page load is one, then returns the signed-in user (or null). */
export async function currentUser(users: UserManager): Promise<User | null> {
  const params = new URLSearchParams(window.location.search);
  if (params.has("code") && params.has("state")) {
    const user = await users.signinRedirectCallback();
    window.history.replaceState({}, "", window.location.pathname + window.location.hash);
    return user;
  }
  const user = await users.getUser();
  return user && !user.expired ? user : null;
}
