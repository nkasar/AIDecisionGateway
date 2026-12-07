import { useCallback, useEffect, useState } from "react";
import { ApiError } from "./api";
import { useSession } from "./context";

/** Loads data and reloads on demand; errors go to the status bar. */
export function useLoad<T>(load: () => Promise<T>, deps: unknown[]): { data: T | null; reload: () => void; loading: boolean } {
  const { notify } = useSession();
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);
  useEffect(() => {
    let live = true;
    setLoading(true);
    load().then(d => { if (live) setData(d); })
      .catch(e => notify(e instanceof Error ? e.message : String(e), true))
      .finally(() => { if (live) setLoading(false); });
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);
  return { data, loading, reload: useCallback(() => setTick(t => t + 1), []) };
}

/** Runs a write, reports the outcome, and calls `then` on success. */
export function useAction() {
  const { notify } = useSession();
  const [busy, setBusy] = useState(false);
  const run = async (what: string, action: () => Promise<unknown>, then?: () => void) => {
    setBusy(true);
    try {
      await action();
      notify(what);
      then?.();
    } catch (e) {
      if (e instanceof ApiError) {
        const extra = e.errors.length ? ": " + e.errors.join("; ") : "";
        notify(e.status === 412 ? "Someone else changed this item first. It has been reloaded; review and try again." : `${e.message}${extra}`, true);
        if (e.status === 412) then?.();
      } else notify(e instanceof Error ? e.message : String(e), true);
    } finally {
      setBusy(false);
    }
  };
  return { busy, run };
}
