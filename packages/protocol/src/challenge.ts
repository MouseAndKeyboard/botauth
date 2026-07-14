import { canonicalize, sha256, b64url } from './json.js';
import { DOMAIN_DECISION } from './conventions.js';

/**
 * THE challenge preimage (§3.4) — the single most load-bearing artifact.
 * Two-phase: the decider declares per-action outcomes, the broker returns a challenge
 * bound to (proposal, exact rendered blocks, declared outcomes, decider, endpoint,
 * credential, nonce). Binding blocksHash + outcomesHash is v1-or-never. The product
 * name never appears here — typ is the neutral `az/1/decision`.
 */
export interface ChallengePreimage {
  typ: typeof DOMAIN_DECISION;
  broker: string;
  tenant: string;
  solicitation: string;
  proposalHash: string;
  blocksHash: string;
  outcomesHash: string;
  decider: string;
  endpoint: string;
  credential?: string;
  nonce: string;
  iatMs: number;
  expMs: number;
}

/** The bytes the authenticator signs, plus its base64url form (the WebAuthn challenge). */
export function approvalChallenge(pre: ChallengePreimage): { bytes: Uint8Array; b64: string; preimageJcs: string } {
  const preimageJcs = canonicalize(pre);
  const bytes = sha256(preimageJcs);
  return { bytes, b64: b64url(bytes), preimageJcs };
}

/** Canonical hash of a per-action outcome vector (order-independent by actionId). */
export function outcomesHash(outcomes: { actionId: string; outcome: 'approved' | 'denied' }[]): string {
  const sorted = [...outcomes].sort((a, b) => (a.actionId < b.actionId ? -1 : 1));
  return 'sha256:' + b64url(sha256(canonicalize(sorted)));
}
