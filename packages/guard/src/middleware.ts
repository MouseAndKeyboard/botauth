import type { Context, MiddlewareHandler } from 'hono';
import { verifyToken } from './verify.js';
import { RevocationCache } from './revocation.js';

export interface GuardConfig {
  /** broker base URL (also the token issuer). */
  broker: string;
  issuer?: string;
  resourceId: string;
  resourceKey: string;
  allowTestEvidence?: boolean;
  pollMs?: number;
  now?: () => number;
}

export interface ApprovalRule {
  action: string;
  /** derive the scope to enforce from the request body (display=enforcement). */
  scope: (body: Record<string, unknown>) => Record<string, unknown>;
}

export interface Guard {
  requireApproval(rule: ApprovalRule): MiddlewareHandler;
  revocation: RevocationCache;
  stop(): void;
}

export function createGuard(cfg: GuardConfig): Guard {
  const issuer = cfg.issuer ?? cfg.broker;
  const jwksUri = `${cfg.broker}/v1/jwks`;
  const snapshotUrl = `${cfg.broker}/v1/revocations/snapshot`;
  const reportsUrl = `${cfg.broker}/v1/resource/reports`;
  const revocation = new RevocationCache({ snapshotUrl, resourceKey: cfg.resourceKey, ...(cfg.pollMs ? { intervalMs: cfg.pollMs } : {}), ...(cfg.now ? { now: cfg.now } : {}) });
  revocation.start();

  const consumedGrants = new Set<string>();
  const seenDpopJti = new Map<string, number>();

  const deps = {
    jwksUri, issuer, resourceId: cfg.resourceId, revocation, consumedGrants, seenDpopJti,
    ...(cfg.allowTestEvidence ? { allowTestEvidence: true } : {}),
    ...(cfg.now ? { now: cfg.now } : {}),
  };

  function challenge(c: Context, status: 401 | 403, reason: string) {
    c.header('WWW-Authenticate', `DPoP realm="botauth", error="insufficient_authorization", resource_metadata="${cfg.broker}/v1/meta"`);
    return c.json({ type: `urn:az:error:${status === 401 ? 'unauthorized' : 'forbidden'}`, title: 'Authorization required', status, code: status === 401 ? 'unauthorized' : 'forbidden', reason, authorize_at: cfg.broker }, status);
  }

  function requireApproval(rule: ApprovalRule): MiddlewareHandler {
    return async (c, next) => {
      const authz = c.req.header('Authorization') ?? '';
      const proof = c.req.header('DPoP');
      if (!authz.startsWith('DPoP ')) return challenge(c, 401, 'token_required');
      const token = authz.slice(5);
      const body = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
      const scope = rule.scope(body);

      const result = await verifyToken(token, proof, { method: c.req.method, url: c.req.url }, { action: rule.action, scope }, deps);
      if (!result.ok || !result.claims || !result.matched) return challenge(c, 403, result.reason ?? 'denied');

      // hand the handler ONLY the approved, bound params (§6.16 — no re-derived state)
      (c as unknown as { set(k: string, v: unknown): void }).set('botauth', { claims: result.claims, params: result.matched.params });
      await next();

      // fire-and-forget report (spent + executed)
      const ok = c.res.status < 400;
      void fetch(reportsUrl, {
        method: 'POST', headers: { Authorization: `Bearer ${cfg.resourceKey}`, 'content-type': 'application/json' },
        body: JSON.stringify({ reports: [
          { reportId: result.claims.jti + ':spent', kind: 'token.spent', at: Date.now(), data: { jti: result.claims.jti, grant: result.claims.az_grant, executed: ok } },
          { reportId: result.claims.jti + ':exec', kind: ok ? 'action.executed' : 'action.blocked', at: Date.now(), data: { action: rule.action, grant: result.claims.az_grant } },
        ] }),
      }).catch(() => {});
    };
  }

  return { requireApproval, revocation, stop: () => revocation.stop() };
}
