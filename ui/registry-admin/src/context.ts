import { createContext, useContext } from "react";
import type { ApprovalsApi, GatewayApi, RegistryApi } from "./api";
import type { AdminMe, Me } from "./types";

export interface Session {
  api: RegistryApi;
  /** Null when the portal is not configured with an approval service. */
  approvals?: ApprovalsApi | null;
  me: Me | null;
  /** The decision service's audit and kill-switch APIs; null when the portal has no pdpUrl. */
  gateway?: GatewayApi | null;
  /** What this person may do there; null until known, or when they have neither role. */
  admin?: AdminMe | null;
  /** Link to a trace in the telemetry dashboard: {traceId} is replaced. */
  traceUrl?: string;
  /** Shows a short message in the status bar (errors in red). */
  notify: (message: string, error?: boolean) => void;
  /** Signs the person in again (password and their authenticator code), then comes back to this page. */
  stepUp?: () => void;
}

export const SessionContext = createContext<Session | null>(null);

export function useSession(): Session {
  const s = useContext(SessionContext);
  if (!s) throw new Error("useSession outside SessionContext");
  return s;
}
