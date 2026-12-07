import { useState } from "react";
import { EventList, Section } from "../components";
import { useSession } from "../context";
import { useAction, useLoad } from "../hooks";

export function ChangeLog() {
  const { api } = useSession();
  const { data, reload } = useLoad(() => api.events({ limit: 200 }), []);
  const { busy, run } = useAction();
  const [verdict, setVerdict] = useState<string | null>(null);
  return (
    <Section title="Change log" actions={
      <div className="actions">
        <button onClick={reload}>Refresh</button>
        <button disabled={busy} onClick={() => void run("Chain checked.", async () => {
          const v = await api.verifyChain();
          const text = v.valid ? `Hash chain intact: ${v.events} entries.` : `Hash chain BROKEN at entry ${v.brokenAt}: ${v.error}`;
          setVerdict(text);
        })}>Verify hash chain</button>
      </div>}>
      {verdict && <p className={verdict.includes("BROKEN") ? "warn" : "ok"}>{verdict}</p>}
      <EventList events={data} />
    </Section>
  );
}
