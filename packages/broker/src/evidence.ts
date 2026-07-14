import { createPublicKey, verify as nodeVerify } from 'node:crypto';
import type { JsonWebKey } from 'node:crypto';
import type { EvidenceVerifier, EvidenceContext } from '@botauth/kernel';
import type { EvidenceEnvelope } from '@botauth/protocol';
import { outcomesHash } from '@botauth/protocol';

/** The declared outcomes MUST match the outcome vector bound into the challenge (two-phase). */
function outcomesBound(ev: EvidenceEnvelope, ctx: EvidenceContext): boolean {
  return outcomesHash(ev.outcomes) === ctx.preimage.outcomesHash;
}

/** core/key-assertion: an EC P-256 key signs the exact challenge bytes (headless + non-WebAuthn). */
export const keyAssertionVerifier: EvidenceVerifier = {
  type: 'core/key-assertion',
  async verify(ev, ctx) {
    if (!ctx.credential) return { ok: false, reason: 'no_credential' };
    if (ctx.credential.status !== 'active') return { ok: false, reason: 'credential_revoked' };
    if (!outcomesBound(ev, ctx)) return { ok: false, reason: 'outcomes_not_bound' };
    const sigB64 = ev.payload['signature'] as string | undefined;
    if (!sigB64) return { ok: false, reason: 'no_signature' };
    try {
      const key = createPublicKey({ key: ctx.credential.publicKeyJwk as unknown as JsonWebKey, format: 'jwk' });
      const ok = nodeVerify('SHA256', Buffer.from(ctx.challengeBytes), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(sigB64, 'base64url'));
      return ok ? { ok: true } : { ok: false, reason: 'bad_signature' };
    } catch (e) {
      return { ok: false, reason: 'verify_error:' + (e as Error).message };
    }
  },
};

/** core/tap: deny-only. Declining needs no cryptographic proof (a channel can only deny). */
export const tapVerifier: EvidenceVerifier = {
  type: 'core/tap',
  async verify(ev) {
    const allDeny = ev.outcomes.length > 0 && ev.outcomes.every((o) => o.outcome === 'denied');
    return allDeny ? { ok: true } : { ok: false, reason: 'tap_is_deny_only' };
  },
};

/** core/test-stub: CI only. Accepts iff the broker opted into allowTestEvidence; tokens minted
 *  from it carry env:'test', which prod verifiers reject (§6.11). */
export const testStubVerifier: EvidenceVerifier = {
  type: 'core/test-stub',
  async verify(ev, ctx) {
    if (!ctx.allowTestEvidence) return { ok: false, reason: 'test_evidence_disabled' };
    if (!outcomesBound(ev, ctx)) return { ok: false, reason: 'outcomes_not_bound' };
    return { ok: true };
  },
};

export function defaultVerifiers(): Map<string, EvidenceVerifier> {
  return new Map([keyAssertionVerifier, tapVerifier, testStubVerifier].map((v) => [v.type, v]));
}
