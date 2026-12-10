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
}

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
  roles: string[];
}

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
