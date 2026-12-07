import { canApprove, canEdit, fourEyesBlock, lifecycleActions } from "../access";
import { useSession } from "../context";
import { useAction } from "../hooks";
import type { Agent, Tool } from "../types";

/** Submit / approve / suspend / reactivate / retire, as the item's status and the user's roles allow. */
export function LifecycleButtons({ type, item, onDone }: { type: "agents" | "tools"; item: Agent | Tool; onDone: () => void }) {
  const { api, me } = useSession();
  const { busy, run } = useAction();
  return (
    <div className="actions">
      {lifecycleActions(item.status).map(a => {
        const allowed = a.approver ? canApprove(me) : canEdit(me);
        const fourEyes = a.action === "approve" ? fourEyesBlock(me, item.lastChangedBy) : null;
        const title = !allowed ? `Needs the ${a.approver ? "registry.approver" : "registry.editor"} role.` : fourEyes ?? "";
        return (
          <button key={a.action} className={a.danger ? "danger" : a.action === "approve" ? "primary" : ""}
            disabled={busy || !allowed || !!fourEyes} title={title}
            onClick={() => {
              const reason = window.prompt(`${a.label} ${item.id}: reason (recorded in the change log)`, "");
              if (reason === null) return;
              void run(`${item.id}: ${a.label.toLowerCase()} done.`, () => api.lifecycle(type, item.id, a.action, item.version, reason || undefined), onDone);
            }}>
            {a.label}
          </button>
        );
      })}
    </div>
  );
}
