import { Hono } from 'hono';
import { createGuard, type GuardConfig } from '@botauth/guard';
import type { Manifest } from '@botauth/kernel';

export const RESOURCE_BASE = 'http://localhost:4412';

/** A capability manifest: describe your actions once, in plain language. */
export const manifest: Manifest = {
  resource: RESOURCE_BASE,
  provider: 'Acme Payments',
  actions: [
    {
      type: 'com.acme/refund',
      title: 'Issue a refund',
      describe: 'Refund {{amount.amount}} {{amount.currency}} to {{customer}}',
      risk: 'high',
      sideEffects: 'irreversible',
      tier: 'core/transaction',
      singleUse: true,
      material: ['amount', 'customer'],
    },
    {
      type: 'com.acme/read-balance',
      title: 'Read account balance',
      describe: 'View the current balance of account {{account}}',
      risk: 'low',
      sideEffects: 'read-only',
      tier: 'core/standard',
      singleUse: false,
      material: [],
    },
  ],
};

/** The resource dev's whole integration: a manifest + requireApproval on the sensitive routes. */
export function buildResource(guardCfg: GuardConfig) {
  const app = new Hono();
  const guard = createGuard(guardCfg);
  let balance = 500;

  app.post('/refunds', guard.requireApproval({
    action: 'com.acme/refund',
    scope: (b) => ({ amount: b['amount'], customer: b['customer'] }),
  }), (c) => {
    const { params } = (c as unknown as { get(k: string): { params: Record<string, unknown> } }).get('botauth');
    // execute strictly from the approved, bound params (§6.16) — never re-derived state
    const amt = params['amount'] as { amount: string };
    balance -= Number(amt.amount);
    return c.json({ refunded: params['amount'], to: params['customer'], balance });
  });

  app.post('/balance', guard.requireApproval({
    action: 'com.acme/read-balance',
    scope: (b) => ({ account: b['account'] }),
  }), (c) => c.json({ balance }));

  return { app, guard };
}
