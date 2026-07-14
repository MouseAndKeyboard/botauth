import { jwtVerify, createRemoteJWKSet, decodeProtectedHeader, importJWK, calculateJwkThumbprint } from 'jose';
import type { JWK } from 'jose';
import { createHash } from 'node:crypto';
import type { TokenClaims, AuthorizationDetail } from '@botauth/protocol';
import type { RevocationCache } from './revocation.js';

const b64url = (b: Uint8Array) => Buffer.from(b).toString('base64url');
const sha256 = (s: string | Uint8Array) => new Uint8Array(createHash('sha256').update(s).digest());

export interface VerifyDeps {
  jwksUri: string;
  issuer: string;
  resourceId: string;
  revocation: RevocationCache;
  /** shared across instances in prod (§6.8); in-memory here. */
  consumedGrants: Set<string>;
  seenDpopJti: Map<string, number>;
  allowTestEvidence?: boolean;
  now?: () => number;
}

export interface VerifyResult {
  ok: boolean;
  reason?: string;
  claims?: TokenClaims;
  matched?: AuthorizationDetail;
}

const jwksCache = new Map<string, ReturnType<typeof createRemoteJWKSet>>();
function jwks(uri: string) {
  let j = jwksCache.get(uri);
  if (!j) { j = createRemoteJWKSet(new URL(uri)); jwksCache.set(uri, j); }
  return j;
}

/** The normative offline verification algorithm (§3.5, §6). Broker never contacted per call. */
export async function verifyToken(
  token: string,
  dpopProof: string | undefined,
  req: { method: string; url: string },
  want: { action: string; scope: Record<string, unknown> },
  deps: VerifyDeps,
): Promise<VerifyResult> {
  const now = deps.now ?? (() => Date.now());
  const nowSec = Math.floor(now() / 1000);

  // 1. signature + iss/aud/exp/nbf
  let claims: TokenClaims;
  try {
    const { payload } = await jwtVerify(token, jwks(deps.jwksUri), { issuer: deps.issuer, audience: deps.resourceId });
    claims = payload as unknown as TokenClaims;
  } catch (e) { return { ok: false, reason: 'bad_token:' + (e as Error).message }; }

  // 2. version + test-env gate (§6.11)
  if (claims.az_v !== 1) return { ok: false, reason: 'unknown_az_v' };
  if (claims.env === 'test' && !deps.allowTestEvidence) return { ok: false, reason: 'test_token_rejected' };

  // 3. DPoP sender-constraint
  if (!dpopProof) return { ok: false, reason: 'dpop_required' };
  let jkt: string;
  try {
    const header = decodeProtectedHeader(dpopProof);
    if (header.typ !== 'dpop+jwt' || !header.jwk) return { ok: false, reason: 'dpop_header' };
    const key = await importJWK(header.jwk as JWK, 'ES256');
    const { payload } = await jwtVerify(dpopProof, key, { clockTolerance: 5 });
    if (payload['htm'] !== req.method) return { ok: false, reason: 'dpop_htm' };
    if (payload['htu'] !== req.url) return { ok: false, reason: 'dpop_htu' };
    if (Math.abs(nowSec - (payload['iat'] as number)) > 300) return { ok: false, reason: 'dpop_iat' };
    if (payload['ath'] !== b64url(sha256(token))) return { ok: false, reason: 'dpop_ath' };
    // replay (shared store in prod)
    const jti = payload['jti'] as string;
    if (deps.seenDpopJti.has(jti)) return { ok: false, reason: 'dpop_replay' };
    deps.seenDpopJti.set(jti, nowSec);
    jkt = await calculateJwkThumbprint(header.jwk as JWK);
  } catch (e) { return { ok: false, reason: 'dpop:' + (e as Error).message }; }
  if (jkt !== claims.cnf?.jkt) return { ok: false, reason: 'jkt_mismatch' };

  // 4. undo-window tokens require fresh feed contact (§6.6)
  if (claims.nbf && claims.nbf > claims.iat) {
    if (deps.revocation.lastContactSec() < claims.nbf) return { ok: false, reason: 'undo_feed_stale' };
  }

  // 5. staleness: transaction-tier fails closed if the feed went silent (§3.8)
  if (claims.az_stale === 'reject' && deps.revocation.staleFor() > 60) return { ok: false, reason: 'revocation_feed_stale' };

  // 6. revocation + client pause (§5.6)
  if (deps.revocation.isGrantRevoked(claims.az_grant)) return { ok: false, reason: 'grant_revoked' };
  if (deps.revocation.isClientPaused(claims.az_client)) return { ok: false, reason: 'client_paused' };

  // 7. scope match (display = enforcement, §6.3): a bound detail whose params equal the request scope
  const matched = claims.authorization_details.find(
    (d) => d.type === want.action && Object.entries(want.scope).every(([k, v]) => JSON.stringify(d.params[k]) === JSON.stringify(v)),
  );
  if (!matched) return { ok: false, reason: 'scope_mismatch' };

  // 8. single-use consume keyed on GRANT, not jti (§6.1) — atomic set-if-absent
  if (claims.az_use === 'single') {
    if (deps.consumedGrants.has(claims.az_grant)) return { ok: false, reason: 'grant_already_spent' };
    deps.consumedGrants.add(claims.az_grant);
  }

  return { ok: true, claims, matched };
}
