import type { DisplayBlock, ProposalCore } from '@botauth/protocol';
import { hashJcs } from '@botauth/protocol';
import type { Manifest, Plan } from './ports.js';

function fill(tmpl: string, params: Record<string, unknown>): string {
  return tmpl.replace(/\{\{(\w+(?:\.\w+)*)\}\}/g, (_, path: string) => {
    const v = path.split('.').reduce<unknown>((o, k) => (o && typeof o === 'object' ? (o as Record<string, unknown>)[k] : undefined), params);
    return v == null ? '' : String(v);
  });
}

/**
 * The ONE renderer (§6.5). The broker composes what the human sees from manifest + scope;
 * the agent's only contribution is the quarantined core/agent-note. blocksHash is computed
 * over these exact bytes and bound into BOTH the challenge and the receipt.
 */
export function composeBlocks(proposal: ProposalCore, manifest: Manifest, _plan: Plan): DisplayBlock[] {
  const blocks: DisplayBlock[] = [];

  for (const action of proposal.actions) {
    const def = manifest.actions.find((d) => d.type === action.type);
    if (!def) throw new Error(`compose: action not in manifest: ${action.type}`);

    // an amount block is critical (payments) — its values must be enforced (checked at guard boot)
    const amount = (action.params as Record<string, unknown>)['instructedAmount'] ?? (action.params as Record<string, unknown>)['amount'];
    if (amount && typeof amount === 'object') {
      blocks.push({ id: `${action.id}:amount`, type: 'core/amount', critical: true, body: { amount, payee: manifest.provider, reference: (action.params as Record<string, unknown>)['reference'] ?? null } });
    }

    blocks.push({
      id: `${action.id}:what`,
      type: 'core/action-list',
      critical: def.sideEffects === 'irreversible',
      body: { title: def.title, summary: fill(def.describe, action.params as Record<string, unknown>), risk: def.risk },
    });
  }

  // quarantined agent text (never authored by the agent into any other block)
  if (proposal.purpose) {
    blocks.push({ id: 'agent-note', type: 'core/agent-note', critical: false, body: { text: sanitizeNote(proposal.purpose), verified: false } });
  }

  return blocks;
}

/** NFKC + strip bidi/zero-width (§6.15). */
export function sanitizeNote(s: string): string {
  return s.normalize('NFKC').replace(/[​-‏‪-‮⁦-⁩﻿]/g, '').slice(0, 280);
}

export function computeBlocksHash(blocks: DisplayBlock[]): string {
  return hashJcs(blocks);
}
