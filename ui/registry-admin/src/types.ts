// Shapes returned by the registry API (DecisionGateway.Registry.Api).

export type Lifecycle = "Draft" | "PendingReview" | "Approved" | "Suspended" | "Retired";
export type Enforcement = "Enforce" | "Shadow";
export type GrantStatus = "Requested" | "Approved" | "Rejected" | "Revoked";

export interface Agent {
  id: string;
  description: string;
  owner: string;
  autonomy: "Delegated" | "Autonomous";
  riskTier: number;
  status: Lifecycle;
  enforcement: Enforcement;
  reviewBy?: string | null;
  version: number;
  lastChangedBy: string;
  updatedAt: string;
  tools: string[];
  limits?: AgentLimits | null;
  /** Highest data classification the agent may touch (P2.7); unset: no ceiling. */
  maxClassification?: Classification | null;
  /** Its tokens must be DPoP-bound (P2.8); unset: required from risk tier 2. */
  requireDpop?: boolean | null;
}

export type Classification = "Public" | "Internal" | "Confidential" | "Restricted";

/** Agent-wide limits (P2.4); unset or 0 means no limit. */
export interface AgentLimits {
  ratePerMinute?: number | null;
  costPerDayUsd?: number | null;
  costPerRunUsd?: number | null;
  maxCallsPerRun?: number | null;
  maxRunMinutes?: number | null;
}

/** Per-tool limits (P2.4); unset values come from the risk tier. */
export interface ToolLimits {
  ratePerMinute?: number | null;
  dailyQuota?: number | null;
  monthlyQuota?: number | null;
  costUsd?: number | null;
  loopMaxRepeats?: number | null;
  loopWindowSeconds?: number | null;
}

/** Step-up (P2.3): delegated calls need a recent sign-in of this strength. Unset: tier 3 needs mfa within 600 s. */
export interface StepUpPolicy {
  required?: boolean;
  acr?: "pwd" | "mfa";
  maxAgeSeconds?: number;
}

export interface ToolManifest {
  id: string;
  description: string;
  owner: string;
  riskTier: number;
  sideEffect: "None" | "Reversible" | "Irreversible";
  enforcement: Enforcement;
  status?: Lifecycle;
  requiredScopes?: string[];
  requiredArguments?: string[];
  limits?: ToolLimits | null;
  stepUp?: StepUpPolicy | null;
  [key: string]: unknown;
}

export interface Tool {
  id: string;
  description: string;
  owner: string;
  riskTier: number;
  sideEffect: "None" | "Reversible" | "Irreversible";
  status: Lifecycle;
  enforcement: Enforcement;
  version: number;
  lastChangedBy: string;
  updatedAt: string;
  manifest: ToolManifest;
  agents: string[];
}

export type ToolSummary = Pick<Tool, "id" | "description" | "owner" | "riskTier" | "sideEffect" | "status" | "enforcement">;

export interface Grant {
  id: string;
  agentId: string;
  toolId: string;
  status: GrantStatus;
  reason?: string | null;
  requestedBy: string;
  requestedAt: string;
  decidedBy?: string | null;
  decidedAt?: string | null;
  decisionReason?: string | null;
  expiresAt?: string | null;
}

export interface AccessMatrix {
  agents: Agent[];
  tools: ToolSummary[];
  grants: Grant[];
}

export interface Version {
  version: number;
  manifest: Record<string, unknown>;
  manifestHash: string;
  createdBy: string;
  createdAt: string;
  approvedBy?: string | null;
  approvedAt?: string | null;
}

export interface RegistryEvent {
  revision: number;
  at: string;
  actor: string;
  action: string;
  entityType: string;
  entityId: string;
  version?: number | null;
  reason?: string | null;
  details?: string | null;
}

export interface Me {
  actor: string;
  /** The signed-in person's tenant (P3.9): every list in the portal is this tenant's. */
  tenant?: string;
  roles: string[];
}

// Shapes returned by the decision service's admin APIs (DecisionGateway.Decision.Api, P2.5).

export type Outcome = "Permit" | "PermitWithObligations" | "Deny" | "RequireApproval" | "RequireStepUp" | "RequireConsent";
export const OUTCOMES: Outcome[] = ["Permit", "PermitWithObligations", "Deny", "RequireApproval", "RequireStepUp", "RequireConsent"];

// The Consent Center (P2.6): which agents may use which tools for the signed-in user.

export type ConsentKind = "Standing" | "TimeBound" | "Task";

/** One user's consent for one agent to use one tool. */
export interface Consent {
  user: string;
  agent: string;
  tool: string;
  kind: ConsentKind;
  grantedAt: string;
  /** Null for a standing consent. */
  expiresAt?: string | null;
  /** Set for a task-bound consent. */
  task?: string | null;
  active: boolean;
}

export interface ConsentableTool { id: string; description: string; riskTier: number; sideEffect: string }
export interface ConsentableAgent { id: string; description: string; owner: string; tools: ConsentableTool[] }
export interface MyConsents { user: string; consents: Consent[]; agents: ConsentableAgent[] }
export interface ConsentGrant { agent: string; tools: string[]; kind: ConsentKind; expiresAt?: string; task?: string }

/** What the signed-in person may do with the audit and kill switches. */
export interface AdminMe {
  actor: string;
  tenant?: string;
  roles: string[];
  canReadAudit: boolean;
  canOperate: boolean;
  /** Engaging or releasing a switch would first ask for a fresh sign-in with the authenticator code. */
  stepUpToOperate: boolean;
}

/** One record of the decision audit: a decision, or (kind "admin") an operator action such as a kill switch. */
export interface AuditRecord {
  sequence: number;
  decisionId: string;
  timestamp: string;
  tenant: string;
  subject: string;
  actors: string[];
  tool: string;
  resource?: string | null;
  argumentsHash: string;
  decision: Outcome;
  reasons: { code: string; message: string; source?: string | null }[];
  obligations: { type: string; value: string }[];
  stages: { stage: string; result: string; durationMs: number; detail?: string | null }[];
  durationMs: number;
  traceId?: string | null;
  taskId?: string | null;
  shadowDecision?: Outcome | null;
  enforcementPoint?: string | null;
  approvalId?: string | null;
  kind?: string | null;
  prevHash: string;
  hash: string;
}

export interface AuditPage { items: AuditRecord[]; next?: number | null }

export interface AuditQuery {
  agent?: string; user?: string; tool?: string; outcome?: Outcome | ""; approvalId?: string;
  from?: string; to?: string; before?: number; limit?: number;
}

/** One record checked against its neighbours in the hash chain. */
export interface AuditCheck { sequence: number; hashValid: boolean; linkedToPrevious: boolean; linkedToNext?: boolean | null; valid: boolean }

export type KillSwitchScope = "Global" | "Tenant" | "Agent" | "Tool";

export interface KillSwitch { scope: KillSwitchScope; target: string; reason: string; activatedBy: string; activatedAt: string }

// Shapes returned by the approval service (DecisionGateway.Approvals.Api).

export type CallApprovalStatus = "Pending" | "Approved" | "Rejected" | "Expired" | "Cancelled" | "Used";

/** A tool call that waits (or waited) for a person: what the agent wants to do, for whom, and why it was held. */
export interface CallApproval {
  id: string;
  status: CallApprovalStatus;
  summary: string;
  subject: string;
  actors: string[];
  agent: string;
  agentOwner?: string | null;
  tool: string;
  riskTier: number;
  arguments: Record<string, unknown>;
  argumentsHash: string;
  resource?: string | null;
  reasons: { code: string; message: string; source?: string | null }[];
  approvers: string[];
  decisionId: string;
  createdAt: string;
  expiresAt: string;
  decidedBy?: string | null;
  decidedAt?: string | null;
  note?: string | null;
  usedAt?: string | null;
  /** The server's verdict for the signed-in person: separation of duties and the tool's approvers. */
  canDecide: boolean;
  whyNot?: string | null;
  /** Approving (not rejecting) needs a fresh MFA sign-in first: tier-3 calls, P2.3. */
  stepUpToApprove?: boolean;
}

/** What is usual for one agent (P3.6), from its permitted calls over the baseline window. Hours are UTC. */
export interface AgentBaseline {
  agent: string;
  ready: boolean;
  from: string;
  to: string;
  calls: number;
  activeDays: number;
  peakPerMinute: number;
  tools: { tool: string; calls: number }[];
  hours: number[];
  amounts: { tool: string; count: number; median: number; p95: number; max: number }[];
}

/** An agent's baseline and what it takes to be ready: until then the signals that compare with it stay quiet. */
export interface BaselineView {
  agent: string;
  refreshedAt: string | null;
  ready: boolean;
  needs: { calls: number; days: number; windowDays: number };
  baseline: AgentBaseline | null;
}

/** An agent's calls for one subject stopped for a while after an error storm (P3.6). */
export interface RiskPause {
  agent: string;
  subject: string;
  reason: string;
  since: string;
  until: string;
}
