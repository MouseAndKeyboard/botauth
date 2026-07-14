import type { Grant, TokenClaims, AuthorizationDetail } from '@botauth/protocol';
import { tier } from '@botauth/protocol';

export interface MintParams {
  grant: Grant;
  actionIds: string[]; // subset to project (default = all approved)
  jkt: string; // DPoP key thumbprint
  iss: string;
  aud: string;
  jti: string;
  tokenId: string;
  proposalHash: string;
  tierId: string;
  nowSec: number;
  ttlSec: number;
  nbfSec?: number;
  actorSub?: string; // delegation chain principal
}

/** Build the token claim set projected from a grant (§3.5). The verifier keys on az_grant,
 *  az_risk, az_stale — all closed and derived here. */
export function buildTokenClaims(p: MintParams): TokenClaims {
  const t = tier(p.tierId);
  const selected = p.grant.actions.filter((a) => p.actionIds.includes(a.actionId));
  if (selected.length === 0) throw new Error('mint: no actions selected');

  const authorization_details: AuthorizationDetail[] = selected.map((a) => ({
    type: a.type,
    params: a.params,
    constraints: a.constraints,
  }));

  const anySingleUse = selected.some((a) => a.spendBudget !== null);

  const claims: TokenClaims = {
    iss: p.iss,
    sub: p.grant.subject,
    aud: p.aud,
    iat: p.nowSec,
    exp: p.nowSec + p.ttlSec,
    jti: p.jti,
    cnf: { jkt: p.jkt },
    authorization_details,
    az_v: 1,
    az_grant: p.grant.id,
    az_client: p.grant.client,
    az_receipt: p.grant.receipt,
    az_phash: p.proposalHash,
    az_tenant: p.grant.tenant,
    az_use: anySingleUse ? 'single' : 'multi',
    az_tier: p.tierId,
    az_risk: t.risk,
    az_stale: t.staleness,
    ...(p.nbfSec ? { nbf: p.nbfSec } : {}),
    ...(p.actorSub ? { act: { sub: p.actorSub } } : {}),
  };
  return claims;
}
