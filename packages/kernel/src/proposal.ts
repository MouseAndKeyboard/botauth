import { newId, hashJcs } from '@botauth/protocol';
import type { ProposalCore, ProposeRequest } from '@botauth/protocol';

export interface ResolvedProposalFields {
  tenant: string;
  client: string;
  resource: string;
  manifestHash: string;
  subject: string; // tenant-policy-resolved decider subject (§6.4), NOT the raw agent hint
  createdAtMs: number;
}

/** Normalize the A5 wire body into the hashed ProposalCore, assigning act_ ids. */
export function normalizeProposal(wire: ProposeRequest, r: ResolvedProposalFields): { core: ProposalCore; hash: string } {
  const actions = wire.actions.map((a) => ({ id: newId('action'), type: a.type, params: a.params }));
  const core: ProposalCore = {
    v: 1,
    tenant: r.tenant,
    client: r.client,
    resource: r.resource,
    manifestHash: r.manifestHash,
    subject: r.subject,
    purpose: wire.purpose,
    nonce: wire.nonce,
    actions,
    createdAtMs: r.createdAtMs,
    ...(wire.links ? { links: { stepUpFor: wire.links.step_up_for, supersedes: wire.links.supersedes, sessionId: wire.links.session_id } } : {}),
    ...(wire.actor_chain ? { actorChain: wire.actor_chain.map((l) => ({ client: l.client, viaGrant: l.via_grant })) } : {}),
  };
  return { core, hash: hashJcs(core) };
}
