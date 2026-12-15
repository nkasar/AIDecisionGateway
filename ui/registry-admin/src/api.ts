import type { AccessMatrix, AdminMe, BaselineView, Consent, ConsentGrant, MyConsents, Agent, AuditCheck, AuditPage, AuditQuery, AuditRecord, CallApproval, CallApprovalStatus, Grant, KillSwitch, KillSwitchScope, Me, RegistryEvent, RiskPause, Tool, ToolManifest, Version } from "./types";

/** A refused request, from the registry's RFC 9457 problem details. */
export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public errors: string[] = []) {
    super(message);
  }
}

export type TokenSource = () => Promise<string | null>;

/** JSON over HTTP with the signed-in user's token; refusals become {@link ApiError}s. */
class HttpApi {
  constructor(private baseUrl: string, private token: TokenSource) {}

  protected async call<T>(method: string, path: string, body?: unknown, ifMatch?: number): Promise<T> {
    const headers: Record<string, string> = { Accept: "application/json" };
    const token = await this.token();
    if (token) headers.Authorization = `Bearer ${token}`;
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (ifMatch !== undefined) headers["If-Match"] = `"${ifMatch}"`;
    const resp = await fetch(this.baseUrl.replace(/\/$/, "") + path, {
      method, headers, body: body === undefined ? undefined : JSON.stringify(body)
    });
    const text = await resp.text();
    const data = text ? JSON.parse(text) : undefined;
    if (!resp.ok) {
      const message = data?.detail ?? data?.title ?? (resp.status === 401 ? "Your session has expired: sign in again." :
        resp.status === 403 ? "Your role does not allow this." : `Request failed (${resp.status}).`);
      throw new ApiError(resp.status, data?.code ?? String(resp.status), message, data?.errors ?? []);
    }
    return data as T;
  }
}

/** The agent and tool registry (DecisionGateway.Registry.Api). */
export class RegistryApi extends HttpApi {
  me = () => this.call<Me>("GET", "/v1/me");
  matrix = () => this.call<AccessMatrix>("GET", "/v1/access-matrix");
  agents = () => this.call<Agent[]>("GET", "/v1/agents");
  tools = () => this.call<Tool[]>("GET", "/v1/tools");
  tool = (id: string) => this.call<Tool>("GET", `/v1/tools/${encodeURIComponent(id)}`);
  versions = (type: "agents" | "tools", id: string) => this.call<Version[]>("GET", `/v1/${type}/${encodeURIComponent(id)}/versions`);
  grants = (q: { agentId?: string; toolId?: string; status?: string } = {}) =>
    this.call<Grant[]>("GET", "/v1/grants?" + new URLSearchParams(Object.entries(q).filter(([, v]) => v) as [string, string][]));
  events = (q: { entityType?: string; entityId?: string; limit?: number } = {}) =>
    this.call<RegistryEvent[]>("GET", "/v1/events?" + new URLSearchParams(Object.entries(q).filter(([, v]) => v !== undefined).map(([k, v]) => [k, String(v)])));
  verifyChain = () => this.call<{ valid: boolean; events: number; brokenAt?: number; error?: string }>("GET", "/v1/events:verify");

  updateAgent = (a: Agent, changes: Partial<Agent>, reason?: string) =>
    this.call<Agent>("PUT", `/v1/agents/${encodeURIComponent(a.id)}`, {
      description: a.description, owner: a.owner, autonomy: a.autonomy, riskTier: a.riskTier,
      enforcement: a.enforcement, reviewBy: a.reviewBy ?? null, limits: a.limits ?? null,
      maxClassification: a.maxClassification ?? null, requireDpop: a.requireDpop ?? null, ...changes, reason
    }, a.version);
  updateTool = (t: Tool, manifest: ToolManifest, reason?: string) =>
    this.call<Tool>("PUT", `/v1/tools/${encodeURIComponent(t.id)}` + (reason ? `?reason=${encodeURIComponent(reason)}` : ""), manifest, t.version);
  lifecycle = (type: "agents" | "tools", id: string, action: string, version: number, reason?: string) =>
    this.call<Agent | Tool>("POST", `/v1/${type}/${encodeURIComponent(id)}:${action}`, { reason }, version);

  requestGrant = (agentId: string, toolId: string, reason?: string, expiresAt?: string) =>
    this.call<Grant>("POST", "/v1/grants", { agentId, toolId, reason, expiresAt: expiresAt || undefined });
  decideGrant = (id: string, action: "approve" | "reject" | "revoke", reason?: string) =>
    this.call<Grant>("POST", `/v1/grants/${id}:${action}`, { reason });
}

const query = (q: object) =>
  new URLSearchParams(Object.entries(q).filter(([, v]) => v !== undefined && v !== null && v !== "").map(([k, v]) => [k, String(v)])).toString();

/** The decision service's admin APIs (DecisionGateway.Decision.Api, P2.5): audit search and the kill switch. */
export class GatewayApi extends HttpApi {
  me = () => this.call<AdminMe>("GET", "/v1/admin/me");
  search = (q: AuditQuery) => this.call<AuditPage>("GET", "/v1/audit/decisions?" + query(q));
  decision = (id: string) => this.call<AuditRecord>("GET", `/v1/audit/decisions/${encodeURIComponent(id)}`);
  check = (id: string) => this.call<AuditCheck>("GET", `/v1/audit/decisions/${encodeURIComponent(id)}/check`);
  verify = () => this.call<{ valid: boolean; recordsChecked: number; firstBrokenSequence?: number | null; message?: string | null }>("GET", "/v1/audit/verify");
  switches = () => this.call<KillSwitch[]>("GET", "/v1/killswitch");
  engage = (scope: KillSwitchScope, target: string, reason: string) =>
    this.call<KillSwitch & { auditId?: string | null }>("POST", "/v1/killswitch", { scope, target: scope === "Global" ? undefined : target, reason });
  release = (scope: KillSwitchScope, target: string, reason?: string) =>
    this.call<void>("DELETE", `/v1/killswitch/${scope}/${encodeURIComponent(target)}?` + query({ reason }));

  // Consent Center (P2.6): any signed-in person, for themselves.
  myConsents = () => this.call<MyConsents>("GET", "/v1/me/consents");
  grantConsent = (grant: ConsentGrant) => this.call<{ consents: Consent[]; auditId?: string | null }>("POST", "/v1/me/consents", grant);
  revokeConsent = (agent: string, tool: string) =>
    this.call<void>("DELETE", `/v1/me/consents/${encodeURIComponent(agent)}/${encodeURIComponent(tool)}`);
  revokeAgent = (agent: string, reason?: string) =>
    this.call<{ agent: string; tools: string[] }>("POST", `/v1/me/consents/${encodeURIComponent(agent)}:revoke`, { reason: reason || undefined });
  /** For admins: consents to review, per agent. */
  consents = (q: { agent?: string; user?: string } = {}) => this.call<Consent[]>("GET", "/v1/admin/consents?" + query(q));

  // Risk (P3.6): an agent's baseline, and error-storm pauses an operator can lift.
  baseline = (agent: string) => this.call<BaselineView>("GET", `/v1/risk/baselines/${encodeURIComponent(agent)}`);
  pauses = () => this.call<RiskPause[]>("GET", "/v1/risk/pauses");
  liftPause = (agent: string, subject: string, reason?: string) =>
    this.call<void>("DELETE", `/v1/risk/pauses/${encodeURIComponent(agent)}?` + query({ subject, reason }));
}

/** The approval service (DecisionGateway.Approvals.Api): tool calls waiting for a person. */
export class ApprovalsApi extends HttpApi {
  list = (status?: CallApprovalStatus) =>
    this.call<CallApproval[]>("GET", "/v1/approvals" + (status ? `?status=${status}` : ""));
  get = (id: string) => this.call<CallApproval>("GET", `/v1/approvals/${encodeURIComponent(id)}`);
  decide = (id: string, action: "approve" | "reject", note?: string) =>
    this.call<CallApproval>("POST", `/v1/approvals/${encodeURIComponent(id)}:${action}`, { note: note || undefined });
}
