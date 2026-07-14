import type {
  ProposalCore, Plan, DisplayBlock, EvidenceEnvelope, Grant, ReceiptBody,
  TokenClaims, Constraint, PerActionOutcome, ChallengePreimage,
} from '@botauth/protocol';

// ---- identity (Decider ≠ Credential ≠ Endpoint) ----------------------------
export interface Credential {
  id: string;
  decider: string;
  kind: 'webauthn' | 'key-assertion';
  publicKeyJwk: Record<string, unknown>;
  coseKeyHash: string; // recorded in the spine; guards the storage-swap attack (§6.2)
  rpId: string;
  origins: string[];
  status: 'active' | 'revoked';
}
export interface Endpoint {
  id: string;
  decider: string;
  kind: string; // e.g. core/wallet
  caps: { blockTypes: string[]; evidenceTypes: string[]; maxPayloadBytes: number };
  bearer: string;
  dpopJkt?: string;
}
export interface Decider {
  id: string;
  tenant: string;
  name: string;
  credentials: Credential[];
  endpoints: Endpoint[];
}

// ---- manifest (resource self-description) -----------------------------------
export interface ActionDef {
  type: string;
  title: string;
  /** plain-language template; {{param}} placeholders filled by the broker. */
  describe: string;
  risk: 'low' | 'medium' | 'high';
  sideEffects: 'read-only' | 'reversible' | 'irreversible';
  tier: string; // vocab tier id
  singleUse: boolean;
  /** which params are shown in a critical block (must be covered by enforced constraints). */
  material: string[];
  /** constraint types the broker binds for this action (point-in-time). */
  constraints?: Constraint[];
}
export interface Manifest {
  resource: string;
  provider: string;
  actions: ActionDef[];
}

// ---- clock + signer (crypto ports; impl in broker) -------------------------
export interface Clock { now(): number }
export interface Signer {
  kid: string;
  /** ES256-sign a JWT (tokens). */
  signJwt(claims: Record<string, unknown>, extraHeader?: Record<string, unknown>): Promise<string>;
  /** ES256-sign a detached-free compact JWS over an arbitrary JSON payload (receipts + events). */
  signJson(payload: Record<string, unknown>, typ: string): Promise<string>;
  publicJwks(): Record<string, unknown>;
}

// ---- routing ---------------------------------------------------------------
export interface RoutingContext {
  tenant: string;
  proposal: ProposalCore;
  /** the tenant-policy-resolved responsible deciders (NOT chosen by the agent, §6.4). */
  deciders: Decider[];
  manifest: Manifest;
  ext: Record<string, unknown>; // reserved enricher bag
}
export interface Router {
  route(ctx: RoutingContext): Plan;
}

// ---- evidence verification (per type) --------------------------------------
export interface EvidenceContext {
  preimage: ChallengePreimage;
  challengeBytes: Uint8Array;
  credential?: Credential;
  allowTestEvidence: boolean;
}
export interface EvidenceVerifier {
  type: string;
  verify(ev: EvidenceEnvelope, ctx: EvidenceContext): Promise<{ ok: boolean; reason?: string }>;
}

// ---- channels --------------------------------------------------------------
export interface Solicitation {
  id: string;
  proposalId: string;
  tenant: string;
  endpoint: string;
  blocks: DisplayBlock[];
  tier: string;
  expiresAtMs: number;
}
export interface ChannelDispatcher {
  kind: string;
  deliver(s: Solicitation): Promise<void>;
}

// re-exports the kernel operates on
export type { ProposalCore, Plan, DisplayBlock, EvidenceEnvelope, Grant, ReceiptBody, TokenClaims, Constraint, PerActionOutcome, ChallengePreimage };
