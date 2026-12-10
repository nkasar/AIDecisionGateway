import { UserManager, WebStorageStateStore, type User } from "oidc-client-ts";

/**
 * Runtime settings from /config.json. approvalsUrl and pdpUrl are optional: without them the call-approvals inbox, and
 * the audit and kill-switch screens, are hidden. traceUrl links a decision to its trace ({traceId} is replaced).
 */
export interface Config { authority: string; clientId: string; apiUrl: string; approvalsUrl?: string; pdpUrl?: string; traceUrl?: string }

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

const RETURN_KEY = "dg.returnTo";

/**
 * Step-up (P2.3): a fresh sign-in, so Keycloak asks for the password and the authenticator code again, and the new
 * token shows an MFA sign-in from just now. The page comes back where it was.
 */
export function signInAgain(users: UserManager): Promise<void> {
  window.sessionStorage.setItem(RETURN_KEY, window.location.hash);
  return users.signinRedirect({ prompt: "login", max_age: 0 });
}

/** The first sign-in. The page comes back where it was, so a link into the portal (such as a consent request) still works. */
export function signIn(users: UserManager): Promise<void> {
  window.sessionStorage.setItem(RETURN_KEY, window.location.hash);
  return users.signinRedirect();
}

/** Finishes a sign-in redirect if this page load is one, then returns the signed-in user (or null). */
export async function currentUser(users: UserManager): Promise<User | null> {
  const params = new URLSearchParams(window.location.search);
  if (params.has("code") && params.has("state")) {
    const user = await users.signinRedirectCallback();
    const back = window.sessionStorage.getItem(RETURN_KEY) ?? window.location.hash;
    window.sessionStorage.removeItem(RETURN_KEY);
    window.history.replaceState({}, "", window.location.pathname + back);
    return user;
  }
  const user = await users.getUser();
  return user && !user.expired ? user : null;
}
