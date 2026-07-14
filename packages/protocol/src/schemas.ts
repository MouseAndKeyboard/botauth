import { z } from 'zod';
import { PURPOSE_MAX, BINDING_MESSAGE_MAX, NONCE_MIN, TTL_MIN, TTL_MAX } from './conventions.js';
import { VOCAB_ID } from './vocab.js';

const vocabId = z.string().regex(VOCAB_ID, 'want {ns}/{type}');
const id = z.string().min(3);

// ---- money (decimal string, never a float) ---------------------------------
export const Money = z.object({
  currency: z.string().length(3),
  amount: z.string().regex(/^\d+(\.\d{1,4})?$/, 'decimal string'),
});
export type Money = z.infer<typeof Money>;

// ---- actions ---------------------------------------------------------------
export const ActionParams = z.record(z.unknown());

/** What the agent submits (no id; broker assigns act_ ULID). */
export const WireAction = z.object({ type: vocabId, params: ActionParams.default({}) });

/** An action instance inside ProposalCore (has an id). */
export const ActionInstance = z.object({ id, type: vocabId, params: ActionParams });
export type ActionInstance = z.infer<typeof ActionInstance>;

// ---- A5 propose request (agent plane) --------------------------------------
export const ProposeRequest = z.object({
  protocol: z.literal(1),
  resource: z.string().min(1),
  subject_hint: z.string().optional(),
  purpose: z.string().max(PURPOSE_MAX),
  binding_message: z.string().max(BINDING_MESSAGE_MAX).optional(),
  ttl: z.number().int().min(TTL_MIN).max(TTL_MAX).optional(),
  nonce: z.string().min(NONCE_MIN),
  actions: z.array(WireAction).min(1),
  links: z.object({ step_up_for: id.optional(), supersedes: id.optional(), session_id: id.optional() }).optional(),
  actor_chain: z.array(z.object({ client: id, via_grant: id.optional() })).optional(),
});
export type ProposeRequest = z.infer<typeof ProposeRequest>;

// ---- ProposalCore (the hashed record) --------------------------------------
export interface ProposalCore {
  v: 1;
  tenant: string;
  client: string;
  resource: string;
  manifestHash: string;
  subject: string;
  purpose: string;
  nonce: string;
  actions: ActionInstance[];
  links?: { stepUpFor?: string; supersedes?: string; sessionId?: string };
  actorChain?: { client: string; viaGrant?: string }[];
  createdAtMs: number;
}

// ---- constraints -----------------------------------------------------------
export const Constraint = z.object({ type: vocabId, params: z.record(z.unknown()) });
export type Constraint = z.infer<typeof Constraint>;

// ---- display blocks (broker-derived; agent-note quarantined) ---------------
export const DisplayBlock = z.object({
  id: z.string(),
  type: vocabId,
  critical: z.boolean().default(false),
  body: z.record(z.unknown()),
});
export type DisplayBlock = z.infer<typeof DisplayBlock>;

// ---- plan (Router output) --------------------------------------------------
export const PlanMode = z.enum(['allow', 'deny', 'solicit']);
export const RequiredEvidence = z.object({ type: vocabId, userVerification: z.boolean().default(false) });
export const Plan = z.object({
  mode: PlanMode,
  deciders: z.array(id),
  quorum: z.object({ threshold: z.number().int().min(1), of: z.number().int().min(1), veto: z.boolean().default(true) }),
  tier: vocabId,
  risk: z.enum(['transaction', 'session']),
  requiredEvidence: z.array(RequiredEvidence),
  channels: z.array(vocabId),
  undoWindowMs: z.number().int().min(0).default(0),
  ttlSec: z.number().int(),
  escalation: z.array(z.unknown()).default([]),
  grantTemplate: z.object({
    kind: z.enum(['single-use', 'standing']),
    constraints: z.array(Constraint).default([]),
    expiresInSec: z.number().int(),
  }),
});
export type Plan = z.infer<typeof Plan>;

// ---- evidence --------------------------------------------------------------
export const EvidenceEnvelope = z.object({
  type: vocabId,
  decider: id,
  endpoint: id,
  credential: id.optional(),
  createdAtMs: z.number().int(),
  /** outcome vector the decider declared (must match the outcome-bound challenge). */
  outcomes: z.array(z.object({ actionId: id, outcome: z.enum(['approved', 'denied']) })),
  /** type-specific payload (e.g. { challengeId, signature, publicKeyJwk } for key-assertion). */
  payload: z.record(z.unknown()),
});
export type EvidenceEnvelope = z.infer<typeof EvidenceEnvelope>;

export const PerActionOutcome = z.object({ actionId: id, outcome: z.enum(['approved', 'denied']), reason: z.string().optional() });
export type PerActionOutcome = z.infer<typeof PerActionOutcome>;

// ---- receipt ---------------------------------------------------------------
export interface ReceiptBody {
  v: 1;
  id: string;
  tenant: string;
  proposalHash: string;
  manifestHash: string;
  plan: Plan;
  evidence: EvidenceEnvelope[];
  outcomes: PerActionOutcome[];
  constraints: Constraint[];
  blocksHash: string;
  challengePreimages: unknown[];
  decidedAtMs: number;
}

// ---- grant -----------------------------------------------------------------
export interface GrantedAction {
  actionId: string;
  type: string;
  params: Record<string, unknown>;
  constraints: Constraint[];
  /** 1 = single-use (per-action budget), null = standing. */
  spendBudget: number | null;
  spent: number;
}
export type GrantStatus = 'active' | 'suspended' | 'revoked' | 'expired' | 'exhausted';
export interface Grant {
  id: string;
  tenant: string;
  client: string;
  subject: string;
  receipt: string;
  resource: string;
  kind: 'single-use' | 'standing';
  actions: GrantedAction[];
  status: GrantStatus;
  createdAtMs: number;
  expiresAtMs: number;
  usage: { mints: number; spends: number };
  parentGrant?: string;
}

// ---- token -----------------------------------------------------------------
export interface AuthorizationDetail {
  type: string;
  params: Record<string, unknown>;
  constraints: Constraint[];
}
export interface TokenClaims {
  iss: string;
  sub: string;
  aud: string;
  iat: number;
  exp: number;
  nbf?: number;
  jti: string;
  cnf: { jkt: string };
  act?: { sub: string; act?: unknown };
  authorization_details: AuthorizationDetail[];
  az_v: 1;
  az_grant: string;
  az_client: string;
  az_receipt: string;
  az_phash: string;
  az_tenant: string;
  az_use: 'single' | 'multi';
  az_tier: string;
  az_risk: 'transaction' | 'session';
  az_stale: 'reject' | 'allow';
  env?: 'test';
}

// ---- decision-plane wire (wallet prepare/decide) ---------------------------
export const PrepareRequest = z.object({
  solicitation: id,
  endpoint: id,
  credential: id.optional(),
  outcomes: z.array(z.object({ actionId: id, outcome: z.enum(['approved', 'denied']) })).min(1),
});
export type PrepareRequest = z.infer<typeof PrepareRequest>;
