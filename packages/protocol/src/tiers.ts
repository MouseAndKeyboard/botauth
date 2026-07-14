import type { RiskClass } from './conventions.js';

/**
 * The single tier registry (§5.4). A tier = presentation + the security floor it implies.
 * Tokens carry the open `az_tier` (informational) plus the CLOSED `az_risk` and `az_stale`
 * derived here at mint — verifier/staleness/TTL key only on those closed values, so adding
 * a new tier never touches the verifier contract.
 */
export interface TierDef {
  id: string;
  minEvidenceStrength: number; // 0..4
  risk: RiskClass;
  staleness: 'reject' | 'allow'; // reject = fail closed when the revocation feed is stale
  undo: boolean;
}

const TIERS = new Map<string, TierDef>();
export function registerTier(t: TierDef): void {
  TIERS.set(t.id, t);
}
export function tier(id: string): TierDef {
  const t = TIERS.get(id);
  if (!t) throw new Error(`unknown tier: ${id}`);
  return t;
}
export function hasTier(id: string): boolean {
  return TIERS.has(id);
}

// v1 core tiers.
registerTier({ id: 'core/notify', minEvidenceStrength: 0, risk: 'session', staleness: 'allow', undo: true });
registerTier({ id: 'core/standard', minEvidenceStrength: 4, risk: 'session', staleness: 'allow', undo: false });
registerTier({ id: 'core/transaction', minEvidenceStrength: 4, risk: 'transaction', staleness: 'reject', undo: false });
registerTier({ id: 'core/dual', minEvidenceStrength: 4, risk: 'transaction', staleness: 'reject', undo: false });
