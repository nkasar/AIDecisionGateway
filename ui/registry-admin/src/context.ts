import { createContext, useContext } from "react";
import type { ApprovalsApi, RegistryApi } from "./api";
import type { Me } from "./types";

export interface Session {
  api: RegistryApi;
  /** Null when the portal is not configured with an approval service. */
  approvals?: ApprovalsApi | null;
  me: Me | null;
  /** Shows a short message in the status bar (errors in red). */
  notify: (message: string, error?: boolean) => void;
}

export const SessionContext = createContext<Session | null>(null);

export function useSession(): Session {
  const s = useContext(SessionContext);
  if (!s) throw new Error("useSession outside SessionContext");
  return s;
}
