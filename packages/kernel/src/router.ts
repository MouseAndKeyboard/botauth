import type { Plan } from '@botauth/protocol';
import { tier as tierDef, TTL_DEFAULT } from '@botauth/protocol';
import type { Router, RoutingContext } from './ports.js';

/**
 * v1 Router (the designed stub). Always solicit the one policy-resolved decider, 1-of-1,
 * passkey-grade evidence, at the highest tier any requested action declares. The future
 * policy engine replaces THIS class behind the same `route()` interface — never the interface.
 */
export class SoloHumanRouter implements Router {
  route(ctx: RoutingContext): Plan {
    const decider = ctx.deciders[0];
    if (!decider) throw new Error('no responsible decider resolved');

    // pick the strongest tier declared by any requested action
    const actionDefs = ctx.proposal.actions.map((a) => {
      const def = ctx.manifest.actions.find((d) => d.type === a.type);
      if (!def) throw new Error(`action not in manifest: ${a.type}`);
      return def;
    });
    const anyIrreversible = actionDefs.some((d) => d.sideEffects === 'irreversible');
    const anyHigh = actionDefs.some((d) => d.risk === 'high');
    const tierId = anyIrreversible ? 'core/transaction' : anyHigh ? 'core/standard' : 'core/standard';
    const t = tierDef(tierId);
    const singleUse = actionDefs.some((d) => d.singleUse) || anyIrreversible;

    // bind point-in-time constraints declared per action (display=enforcement, §6.3)
    const constraints = actionDefs.flatMap((d) => d.constraints ?? []);

    return {
      mode: 'solicit',
      deciders: [decider.id],
      quorum: { threshold: 1, of: 1, veto: true },
      tier: tierId,
      risk: t.risk,
      requiredEvidence: [{ type: 'core/key-assertion', userVerification: true }],
      channels: ['core/wallet'],
      undoWindowMs: 0,
      ttlSec: TTL_DEFAULT,
      escalation: [],
      grantTemplate: {
        kind: singleUse ? 'single-use' : 'standing',
        constraints,
        expiresInSec: t.risk === 'transaction' ? 300 : 900,
      },
    };
  }
}
