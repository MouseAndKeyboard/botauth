import { Hono } from 'hono';
import { verifyToken, RevocationCache } from '@botauth/guard';

/**
 * Language-agnostic protection: a reverse proxy that enforces botauth in front of ANY upstream
 * (Python, Go, Rails, a legacy service). Matched routes require an approved token, verified offline;
 * everything else passes through. The upstream stays oblivious — it just receives approved calls,
 * with the grant/subject/action attached as X-Botauth-* headers.
 */
export interface GatewayRoute {
  method: string;
  /** path pattern: exact, `:param` segments, or a trailing `*` wildcard. */
  path: string;
  action: string;
  /** body fields that form the enforced scope (must match the token, display=enforcement). */
  params?: string[];
}
export interface GatewayConfig {
  broker: string;
  issuer?: string;
  resourceId: string;
  resourceKey: string;
  upstream: string;
  routes: GatewayRoute[];
  pollMs?: number;
}

function segMatch(pattern: string, path: string): boolean {
  const pp = pattern.split('/').filter(Boolean);
  const ps = path.split('/').filter(Boolean);
  for (let i = 0; i < pp.length; i++) {
    if (pp[i] === '*') return true;
    if (pp[i]!.startsWith(':')) { if (ps[i] === undefined) return false; continue; }
    if (pp[i] !== ps[i]) return false;
  }
  return pp.length === ps.length;
}

export function createGateway(cfg: GatewayConfig) {
  const issuer = cfg.issuer ?? cfg.broker;
  const revocation = new RevocationCache({ snapshotUrl: `${cfg.broker}/v1/revocations/snapshot`, resourceKey: cfg.resourceKey, ...(cfg.pollMs ? { intervalMs: cfg.pollMs } : {}) });
  revocation.start();
  const deps = { jwksUri: `${cfg.broker}/v1/jwks`, issuer, resourceId: cfg.resourceId, revocation, consumedGrants: new Set<string>(), seenDpopJti: new Map<string, number>() };
  const reportsUrl = `${cfg.broker}/v1/resource/reports`;

  const app = new Hono();
  app.all('*', async (c) => {
    const url = new URL(c.req.url);
    const route = cfg.routes.find((r) => r.method.toUpperCase() === c.req.method && segMatch(r.path, url.pathname));
    const raw = c.req.method === 'GET' || c.req.method === 'HEAD' ? undefined : await c.req.text();

    const forward = async (extraHeaders: Record<string, string> = {}) => {
      const h = new Headers(c.req.raw.headers);
      h.delete('authorization'); h.delete('dpop'); h.delete('host'); h.delete('content-length');
      for (const [k, v] of Object.entries(extraHeaders)) h.set(k, v);
      const up = await fetch(`${cfg.upstream}${url.pathname}${url.search}`, { method: c.req.method, headers: h, ...(raw !== undefined ? { body: raw } : {}) });
      const buf = await up.arrayBuffer();
      const rh: Record<string, string> = {};
      up.headers.forEach((v, k) => { if (k !== 'content-encoding' && k !== 'transfer-encoding') rh[k] = v; });
      return c.body(buf, up.status as 200, rh);
    };

    // unprotected path → transparent passthrough
    if (!route) return forward();

    // protected path → require an approved token, verified offline
    const authz = c.req.header('Authorization') ?? '';
    const challenge = (status: 401 | 403, reason: string) => {
      c.header('WWW-Authenticate', `DPoP realm="botauth", error="insufficient_authorization", resource_metadata="${cfg.broker}/v1/meta"`);
      return c.json({ type: `urn:az:error:${status === 401 ? 'unauthorized' : 'forbidden'}`, title: 'Authorization required', status, reason, authorize_at: cfg.broker }, status);
    };
    if (!authz.startsWith('DPoP ')) return challenge(401, 'token_required');
    const token = authz.slice(5);
    let body: Record<string, unknown> = {};
    try { body = raw ? JSON.parse(raw) : {}; } catch { /* non-json body */ }
    const scope = Object.fromEntries((route.params ?? []).map((k) => [k, body[k]]));

    const result = await verifyToken(token, c.req.header('DPoP'), { method: c.req.method, url: c.req.url }, { action: route.action, scope }, deps);
    if (!result.ok || !result.claims) return challenge(403, result.reason ?? 'denied');

    const res = await forward({ 'X-Botauth-Grant': result.claims.az_grant, 'X-Botauth-Subject': result.claims.sub, 'X-Botauth-Action': route.action });
    void fetch(reportsUrl, { method: 'POST', headers: { Authorization: `Bearer ${cfg.resourceKey}`, 'content-type': 'application/json' }, body: JSON.stringify({ reports: [{ reportId: result.claims.jti + ':spent', kind: 'token.spent', at: Date.now(), data: { jti: result.claims.jti, grant: result.claims.az_grant, executed: res.status < 400 } }, { reportId: result.claims.jti + ':exec', kind: res.status < 400 ? 'action.executed' : 'action.blocked', at: Date.now(), data: { action: route.action } }] }) }).catch(() => {});
    return res;
  });

  return { app, revocation, stop: () => revocation.stop() };
}
