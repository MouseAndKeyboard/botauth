import { Hono } from 'hono';
import { cors } from 'hono/cors';
import {
  ApiError, newId, hashJcs, approvalChallenge, outcomesHash as computeOutcomesHash, tier as tierDef,
  DOMAIN_DECISION, PROTOCOL_MAJOR, ProposeRequest, PrepareRequest, EvidenceEnvelope,
} from '@botauth/protocol';
import type { ChallengePreimage, Grant, GrantedAction, ReceiptBody, PerActionOutcome } from '@botauth/protocol';
import {
  SoloHumanRouter, normalizeProposal, composeBlocks, computeBlocksHash, buildTokenClaims,
} from '@botauth/kernel';
import type { Router, Manifest, Decider, Credential, Endpoint } from '@botauth/kernel';
import { Store } from './store.js';
import { loadOrGenerateKeys, makeSigner, verifyDpop } from './crypto.js';
import { defaultVerifiers } from './evidence.js';
import { type Persist, MemoryPersist, SqlitePersist } from './persist.js';
import type { Signer } from '@botauth/kernel';

export interface BrokerOptions {
  issuer: string;
  tenant?: string;
  allowTestEvidence?: boolean;
  router?: Router;
  /** durable state. Pass a dbPath (SQLite file) for production, or a Persist, or neither (in-memory). */
  persist?: Persist;
  dbPath?: string;
  /** lock CORS to the wallet origin in production; default reflects any origin (dev). */
  walletOrigin?: string;
  /** gate the admin plane behind a shared key in production. */
  adminKey?: string;
}

export interface Broker {
  app: Hono;
  store: Store;
  signer: Signer;
  issuer: string;
  allowTestEvidence: boolean;
  admin: AdminApi;
}

export interface AdminApi {
  registerResource(manifest: Manifest, responsibleDecider?: string): { resourceId: string; resourceKey: string };
  enrollDecider(name: string): { deciderId: string };
  addCredential(deciderId: string, c: { publicKeyJwk: Record<string, unknown>; kind: 'webauthn' | 'key-assertion'; coseKeyHash: string; rpId?: string }): { credentialId: string };
  addEndpoint(deciderId: string, kind: string, caps: Endpoint['caps']): { endpointId: string; bearer: string };
}

export async function createBroker(opts: BrokerOptions): Promise<Broker> {
  const tenant = opts.tenant ?? newId('tenant');
  const persist: Persist = opts.persist ?? (opts.dbPath ? new SqlitePersist(opts.dbPath) : new MemoryPersist());
  const store = new Store(tenant, persist);
  const keys = await loadOrGenerateKeys(persist);
  const signer = await makeSigner(keys, opts.issuer);
  const router: Router = opts.router ?? new SoloHumanRouter();
  const verifiers = defaultVerifiers();
  const allowTestEvidence = !!opts.allowTestEvidence;
  const now = () => Date.now();

  // ---- helpers -------------------------------------------------------------
  const resourceByUrl = (url: string) => [...store.resources.values()].find((r) => r.manifest.resource === url);
  const endpointByBearer = (bearer?: string): Endpoint | undefined => {
    if (!bearer) return undefined;
    const id = store.endpointsByBearer.get(bearer);
    if (!id) return undefined;
    for (const d of store.deciders.values()) { const e = d.endpoints.find((x) => x.id === id); if (e) return e; }
    return undefined;
  };
  const deciderOf = (endpointId: string): Decider | undefined =>
    [...store.deciders.values()].find((d) => d.endpoints.some((e) => e.id === endpointId));
  const bearer = (auth?: string) => (auth?.startsWith('Bearer ') ? auth.slice(7) : undefined);

  // ---- admin (used by demo + tests; in prod this is the admin plane) --------
  const admin: AdminApi = {
    registerResource(manifest, responsibleDecider) {
      const id = newId('resource');
      const key = 'rk_' + newId('resource').slice(4);
      const manifestHash = hashJcs(manifest);
      store.resources.set(id, { id, tenant, manifest, manifestHash, key, ...(responsibleDecider ? { responsibleDecider } : {}) });
      // display=enforcement (invariant #13): material params must be bound into the token so the
      // guard can scope-match them. Every material param must appear in a critical block's action.
      // The concrete match happens at the guard (requireApproval scope fn vs authorization_details).
      return { resourceId: id, resourceKey: key };
    },
    enrollDecider(name) {
      const id = newId('decider');
      store.deciders.set(id, { id, tenant, name, credentials: [], endpoints: [] });
      return { deciderId: id };
    },
    addCredential(deciderId, c) {
      const d = store.deciders.get(deciderId); if (!d) throw new Error('no decider');
      const cred: Credential = { id: newId('credential'), decider: deciderId, kind: c.kind, publicKeyJwk: c.publicKeyJwk, coseKeyHash: c.coseKeyHash, rpId: c.rpId ?? 'localhost', origins: [], status: 'active' };
      d.credentials.push(cred);
      store.persistDecider(d);
      store.emit('credential.registered', { credentialId: cred.id, decider: deciderId, coseKeyHash: cred.coseKeyHash }, now());
      return { credentialId: cred.id };
    },
    addEndpoint(deciderId, kind, caps) {
      const d = store.deciders.get(deciderId); if (!d) throw new Error('no decider');
      const ep: Endpoint = { id: newId('endpoint'), decider: deciderId, kind, caps, bearer: 'ept_' + newId('endpoint').slice(4) };
      d.endpoints.push(ep);
      store.persistDecider(d);
      store.endpointsByBearer.set(ep.bearer, ep.id);
      store.emit('endpoint.paired', { endpointId: ep.id, decider: deciderId }, now());
      return { endpointId: ep.id, bearer: ep.bearer };
    },
  };

  // ---- app -----------------------------------------------------------------
  const app = new Hono();
  app.use('*', cors({
    origin: opts.walletOrigin ?? ((o) => o), // prod: lock to the wallet origin; dev: reflect
    allowHeaders: ['Authorization', 'Content-Type', 'DPoP', 'Client-Id', 'X-Admin-Key'],
    allowMethods: ['GET', 'POST', 'OPTIONS'],
    exposeHeaders: ['WWW-Authenticate'],
  }));

  const requireAdmin = (c: { req: { header(n: string): string | undefined } }) => {
    if (opts.adminKey && c.req.header('X-Admin-Key') !== opts.adminKey) throw new ApiError('unauthorized', 'admin_key');
  };

  app.onError((err, c) => {
    if (err instanceof ApiError) return c.json(err.toProblem(), err.toProblem().status as 400);
    console.error(err);
    return c.json({ type: 'urn:az:error:internal', title: 'Internal', status: 500, code: 'unprocessable' }, 500);
  });

  // discovery
  app.get('/v1/meta', (c) => c.json({
    protocol: [String(PROTOCOL_MAJOR)], issuer: opts.issuer, tenant,
    jwks_uri: `${opts.issuer}/v1/jwks`,
    capabilities: { evidence: [...verifiers.keys()], challenge: DOMAIN_DECISION },
  }));
  app.get('/v1/jwks', (c) => c.json(signer.publicJwks()));
  app.get('/health', (c) => c.json({ ok: true, tenant, events: store.allEvents().length }));

  // ---- admin plane (provision a hosted broker via CLI/curl; gated by X-Admin-Key) ----------
  app.post('/v1/admin/resources', async (c) => {
    requireAdmin(c);
    const b = await c.req.json();
    return c.json(admin.registerResource(b.manifest, b.responsibleDecider), 201);
  });
  app.post('/v1/admin/deciders', async (c) => {
    requireAdmin(c);
    const b = await c.req.json();
    return c.json(admin.enrollDecider(b.name ?? 'You'), 201);
  });
  app.post('/v1/admin/deciders/:id/endpoints', async (c) => {
    requireAdmin(c);
    const b = await c.req.json().catch(() => ({}));
    const caps = b.caps ?? { blockTypes: ['core/amount', 'core/action-list', 'core/agent-note', 'core/key-value', 'core/risk-note'], evidenceTypes: ['core/key-assertion', 'core/webauthn'], maxPayloadBytes: 16384 };
    const ep = admin.addEndpoint(c.req.param('id'), b.kind ?? 'core/wallet', caps);
    const pairUrl = b.walletUrl ? `${b.walletUrl}/?broker=${encodeURIComponent(opts.issuer)}&pair=${ep.bearer}` : undefined;
    return c.json({ ...ep, pairUrl }, 201);
  });

  // ---- agent plane ---------------------------------------------------------
  app.post('/v1/agent/clients', async (c) => {
    const b = await c.req.json();
    const id = newId('client');
    store.clients.set(id, { id, tenant, name: b.client_name ?? 'agent', softwareId: b.software_id, jwks: b.jwks ?? { keys: [] }, paused: false });
    return c.json({ client_id: id, tenant, created_at: new Date(now()).toISOString() }, 201);
  });

  app.post('/v1/proposals', async (c) => {
    const clientId = c.req.header('Client-Id');
    if (!clientId || !store.clients.get(clientId)) throw new ApiError('unauthorized', 'unknown client');
    await requireDpop(c, 'POST');
    const wire = ProposeRequest.parse(await c.req.json());
    const rr = resourceByUrl(wire.resource);
    if (!rr) throw new ApiError('not_found', 'unknown resource');
    // fail closed: unknown action type (invariant #2)
    for (const a of wire.actions) if (!rr.manifest.actions.find((d) => d.type === a.type)) throw new ApiError('unknown_action_type', a.type);
    // resolve responsible decider from tenant policy, NOT the agent hint (§6.4)
    const decider = rr.responsibleDecider ? store.deciders.get(rr.responsibleDecider) : [...store.deciders.values()][0];
    if (!decider) throw new ApiError('subject_required', 'no responsible decider bound');

    const { core, hash } = normalizeProposal(wire, { tenant, client: clientId, resource: wire.resource, manifestHash: rr.manifestHash, subject: decider.id, createdAtMs: now() });
    const plan = router.route({ tenant, proposal: core, deciders: [decider], manifest: rr.manifest, ext: {} });
    const blocks = composeBlocks(core, rr.manifest, plan);
    const blocksHash = computeBlocksHash(blocks);
    const ttl = wire.ttl ?? plan.ttlSec;
    const proposalId = newId('proposal');
    const solId = newId('solicitation');
    store.proposals.set(proposalId, { id: proposalId, tenant, core, hash, plan, blocks, blocksHash, status: 'pending', solicitation: solId, expiresAtMs: now() + ttl * 1000 });
    store.emit('proposal.created', { proposalId, hash, client: clientId, actions: core.actions.map((a) => a.type) }, now());
    store.emit('proposal.routed', { proposalId, tier: plan.tier, decider: decider.id }, now());
    store.emit('proposal.solicited', { proposalId, solicitation: solId, endpoint: decider.endpoints[0]?.id }, now());

    return c.json({
      proposal: { id: proposalId, hash, status: 'pending', expires_at: new Date(now() + ttl * 1000).toISOString(), actions: core.actions },
      plan: { mode: plan.mode, tier: plan.tier, risk: plan.risk, poll_interval: 1 },
      links: { self: `/v1/proposals/${proposalId}` },
    }, 201);
  });

  app.get('/v1/proposals/:id', (c) => {
    const p = store.proposals.get(c.req.param('id'));
    if (!p) throw new ApiError('not_found');
    if (p.status === 'pending' && now() > p.expiresAtMs) { p.status = 'expired'; store.persistProposal(p); store.emit('proposal.decided', { proposalId: p.id, outcome: 'expired' }, now()); }
    const decision = p.decision ? { outcome: p.decision.outcome, grant_id: p.decision.grant ?? null, receipt_id: p.decision.receipt, actions: p.decision.outcomes } : null;
    return c.json({ proposal: { id: p.id, hash: p.hash, status: p.status }, decision });
  });

  app.post('/v1/grants/:id/tokens', async (c) => {
    const clientId = c.req.header('Client-Id');
    const client = clientId ? store.clients.get(clientId) : undefined;
    if (!client) throw new ApiError('unauthorized', 'unknown client');
    if (client.paused) throw new ApiError('forbidden', 'client_paused');
    const dpop = await requireDpop(c, 'POST');
    const grant = store.grants.get(c.req.param('id'));
    if (!grant || grant.client !== clientId) throw new ApiError('not_found', 'grant');
    if (grant.status === 'revoked') throw new ApiError('forbidden', 'grant_revoked');
    if (grant.status !== 'active') throw new ApiError('conflict', `grant_${grant.status}`);
    // single-use: exactly one mint (closes the re-mint double-execute window, §6.1)
    if (grant.kind === 'single-use' && grant.usage.mints >= 1) throw new ApiError('conflict', 'grant_exhausted');

    const body = await c.req.json().catch(() => ({}));
    const approved = grant.actions.map((a) => a.actionId);
    const actionIds: string[] = Array.isArray(body.actions) && body.actions.length ? body.actions : approved;
    const receipt = store.receipts.get(grant.receipt)!;
    const tierId = receipt.plan.tier;
    const t = tierDef(tierId);
    const ttlSec = t.risk === 'transaction' ? 300 : 900;
    const nowSec = Math.floor(now() / 1000);
    const jti = newId('token');
    const claims = buildTokenClaims({ grant, actionIds, jkt: dpop.jkt, iss: opts.issuer, aud: grant.resource, jti, tokenId: jti, proposalHash: receipt.proposalHash, tierId, nowSec, ttlSec });
    const token = await signer.signJwt(claims as unknown as Record<string, unknown>);
    grant.usage.mints++;
    store.persistGrant(grant);
    store.emit('token.minted', { jti, grant: grant.id, jkt: dpop.jkt, actions: actionIds.length }, now());
    return c.json({ access_token: token, token_type: 'DPoP', expires_in: ttlSec });
  });

  // ---- decision plane (wallet) --------------------------------------------
  // wallet self-registers its credential (the browser holds the private key)
  app.post('/v1/wallet/credentials', async (c) => {
    const ep = endpointByBearer(bearer(c.req.header('Authorization')));
    if (!ep) throw new ApiError('unauthorized', 'endpoint');
    const b = await c.req.json();
    const coseKeyHash = b.coseKeyHash ?? hashJcs(b.publicKeyJwk);
    const { credentialId } = admin.addCredential(ep.decider, { publicKeyJwk: b.publicKeyJwk, kind: b.kind ?? 'key-assertion', coseKeyHash });
    return c.json({ credentialId }, 201);
  });

  // wallet home state: who you are, what standing permissions exist, recent activity
  app.get('/v1/wallet/state', (c) => {
    const ep = endpointByBearer(bearer(c.req.header('Authorization')));
    if (!ep) throw new ApiError('unauthorized', 'endpoint');
    const decider = store.deciders.get(ep.decider)!;
    const grants = [...store.grants.values()].filter((g) => g.subject === decider.id && g.status === 'active' && g.kind === 'standing').map((g) => {
      const rr = [...store.resources.values()].find((r) => r.id === g.resource);
      return { id: g.id, provider: rr?.manifest.provider ?? g.resource, client: store.clients.get(g.client)?.name ?? g.client, actions: g.actions.map((a) => ({ type: a.type, title: rr?.manifest.actions.find((d) => d.type === a.type)?.title ?? a.type })), calls: g.usage.mints };
    });
    const clients = [...store.clients.values()].map((cl) => ({ id: cl.id, name: cl.name, paused: cl.paused, verified: !!cl.softwareId }));
    const activity = store.allEvents().slice(-40).reverse().map((e) => ({ type: e.type, at: e.at, data: e.data }));
    return c.json({ decider: { id: decider.id, name: decider.name }, credentials: decider.credentials.map((x) => ({ id: x.id })), grants, clients, activity });
  });

  app.get('/v1/wallet/solicitations', (c) => {
    const ep = endpointByBearer(bearer(c.req.header('Authorization')));
    if (!ep) throw new ApiError('unauthorized', 'endpoint');
    const out = [...store.proposals.values()]
      .filter((p) => p.status === 'pending' && p.plan.deciders.includes(ep.decider))
      .map((p) => {
        const rr = [...store.resources.values()].find((r) => r.manifest.resource === p.core.resource);
        const cl = store.clients.get(p.core.client);
        return {
          id: p.solicitation, proposal: p.id, tier: p.plan.tier, risk: p.plan.risk, blocks: p.blocks,
          purpose: p.core.purpose, expires_at: new Date(p.expiresAtMs).toISOString(), created_at: new Date(p.core.createdAtMs).toISOString(),
          actions: p.core.actions, client: { name: cl?.name ?? 'Agent', verified: !!cl?.softwareId }, service: { provider: rr?.manifest.provider ?? '' },
        };
      });
    return c.json({ items: out });
  });

  const proposalBySol = (solId: string) => [...store.proposals.values()].find((p) => p.solicitation === solId);

  app.post('/v1/wallet/solicitations/:sol/prepare', async (c) => {
    const ep = endpointByBearer(bearer(c.req.header('Authorization')));
    if (!ep) throw new ApiError('unauthorized', 'endpoint');
    const p = proposalBySol(c.req.param('sol'));
    if (!p || p.status !== 'pending') throw new ApiError('not_found', 'solicitation');
    if (!p.plan.deciders.includes(ep.decider)) throw new ApiError('forbidden', 'not_your_solicitation');
    const req = PrepareRequest.parse(await c.req.json());
    const decider = store.deciders.get(ep.decider)!;
    const cred = req.credential ? decider.credentials.find((x) => x.id === req.credential) : decider.credentials[0];
    const challengeId = newId('challenge');
    const iatMs = now(); const expMs = iatMs + 120_000;
    const preimage: ChallengePreimage = {
      typ: DOMAIN_DECISION, broker: opts.issuer, tenant, solicitation: p.solicitation,
      proposalHash: p.hash, blocksHash: p.blocksHash, outcomesHash: computeOutcomesHash(req.outcomes),
      decider: decider.id, endpoint: ep.id, ...(cred ? { credential: cred.id } : {}), nonce: challengeId, iatMs, expMs,
    };
    const ch = approvalChallenge(preimage);
    store.challenges.set(challengeId, { challengeId, solicitation: p.solicitation, preimage, outcomes: req.outcomes, expiresAtMs: expMs, used: false });
    return c.json({ challengeId, preimage, challenge: ch.b64, credential: cred?.id ?? null });
  });

  app.post('/v1/wallet/solicitations/:sol/decide', async (c) => {
    const ep = endpointByBearer(bearer(c.req.header('Authorization')));
    if (!ep) throw new ApiError('unauthorized', 'endpoint');
    const p = proposalBySol(c.req.param('sol'));
    if (!p || p.status !== 'pending') throw new ApiError('not_found', 'solicitation');
    const ev = EvidenceEnvelope.parse(await c.req.json());
    const verifier = verifiers.get(ev.type);
    if (!verifier) throw new ApiError('unknown_vocab', `evidence ${ev.type}`);
    const challengeId = ev.payload['challengeId'] as string;
    const pend = store.challenges.get(challengeId);
    if (!pend || pend.used || pend.solicitation !== p.solicitation) throw new ApiError('conflict', 'bad_or_used_challenge');
    if (now() > pend.expiresAtMs) throw new ApiError('conflict', 'challenge_expired');
    const decider = store.deciders.get(ep.decider)!;
    const cred = ev.credential ? decider.credentials.find((x) => x.id === ev.credential) : decider.credentials[0];
    const ch = approvalChallenge(pend.preimage);
    const result = await verifier.verify(ev, { preimage: pend.preimage, challengeBytes: ch.bytes, ...(cred ? { credential: cred } : {}), allowTestEvidence });
    store.emit('evidence.added', { proposalId: p.id, type: ev.type, ok: result.ok, reason: result.reason }, now());
    if (!result.ok) throw new ApiError('forbidden', `evidence_rejected:${result.reason}`);
    pend.used = true;
    store.challenges.set(pend.challengeId, pend);

    const decision = settle(p, ev.outcomes, ev, allowTestEvidence);
    return c.json(decision);
  });

  app.post('/v1/wallet/grants/:id/revoke', (c) => {
    const ep = endpointByBearer(bearer(c.req.header('Authorization')));
    if (!ep) throw new ApiError('unauthorized', 'endpoint');
    const g = store.grants.get(c.req.param('id'));
    if (!g) throw new ApiError('not_found');
    g.status = 'revoked';
    store.persistGrant(g);
    store.revokedGrants.set(g.id, g.expiresAtMs);
    store.emit('grant.revoked', { grant: g.id }, now());
    return c.json({ ok: true });
  });

  app.post('/v1/wallet/clients/:id/pause', (c) => {
    const ep = endpointByBearer(bearer(c.req.header('Authorization')));
    if (!ep) throw new ApiError('unauthorized', 'endpoint');
    const cl = store.clients.get(c.req.param('id'));
    if (!cl) throw new ApiError('not_found');
    cl.paused = true;
    store.persistClient(cl);
    store.pausedClients.set(cl.id, now() + 3600_000);
    store.emit('client.paused', { client: cl.id }, now());
    return c.json({ ok: true });
  });

  // ---- resource plane ------------------------------------------------------
  const requireResourceKey = (c: { req: { header(n: string): string | undefined } }) => {
    const key = bearer(c.req.header('Authorization'));
    const r = [...store.resources.values()].find((x) => x.key === key);
    if (!r) throw new ApiError('unauthorized', 'resource_key');
    return r;
  };
  app.get('/v1/revocations/snapshot', (c) => {
    requireResourceKey(c);
    // evict expired grant entries (bounded deny-set)
    for (const [g, until] of store.revokedGrants) if (until < now()) store.revokedGrants.delete(g);
    return c.json({
      seq: store.allEvents().length,
      revoked_grants: [...store.revokedGrants.entries()].map(([grantId, until]) => ({ grantId, until })),
      paused_clients: [...store.pausedClients.entries()].map(([clientId, until]) => ({ clientId, until })),
    });
  });
  app.post('/v1/resource/reports', async (c) => {
    requireResourceKey(c);
    const b = await c.req.json();
    for (const r of b.reports ?? []) store.emit(r.kind === 'action.executed' ? 'action.executed' : r.kind === 'action.blocked' ? 'action.blocked' : 'token.spent', r.data ?? {}, now());
    return c.json({ ok: true });
  });

  // ---- internal ------------------------------------------------------------
  async function requireDpop(c: { req: { header(n: string): string | undefined; url: string } }, htm: string) {
    const proof = c.req.header('DPoP');
    if (!proof) throw new ApiError('unauthorized', 'dpop_required');
    try { return await verifyDpop(proof, { htm, htu: c.req.url, nowSec: Math.floor(now() / 1000) }); }
    catch (e) { throw new ApiError('unauthorized', 'dpop:' + (e as Error).message); }
  }

  function settle(p: import('./store.js').ProposalRecord, outcomes: { actionId: string; outcome: 'approved' | 'denied' }[], ev: import('@botauth/protocol').EvidenceEnvelope, testEv: boolean): Record<string, unknown> {
    const perAction: PerActionOutcome[] = p.core.actions.map((a) => {
      const o = outcomes.find((x) => x.actionId === a.id);
      return { actionId: a.id, outcome: o?.outcome ?? 'denied', ...(o?.outcome === 'approved' ? {} : { reason: 'decider_denied' }) };
    });
    const approvedActions = perAction.filter((o) => o.outcome === 'approved');
    const receiptId = newId('receipt');
    let grantId: string | undefined;
    const constraints = p.plan.grantTemplate.constraints;

    if (approvedActions.length > 0) {
      const rr = [...store.resources.values()].find((r) => r.manifest.resource === p.core.resource)!;
      const grantedActions: GrantedAction[] = approvedActions.map((o) => {
        const act = p.core.actions.find((a) => a.id === o.actionId)!;
        return { actionId: act.id, type: act.type, params: act.params, constraints, spendBudget: p.plan.grantTemplate.kind === 'single-use' ? 1 : null, spent: 0 };
      });
      grantId = newId('grant');
      const grant: Grant = {
        id: grantId, tenant, client: p.core.client, subject: p.core.subject, receipt: receiptId, resource: rr.id,
        kind: p.plan.grantTemplate.kind, actions: grantedActions, status: 'active',
        createdAtMs: now(), expiresAtMs: now() + p.plan.grantTemplate.expiresInSec * 1000, usage: { mints: 0, spends: 0 },
      };
      store.grants.set(grantId, grant);
    }

    const receipt: ReceiptBody = {
      v: 1, id: receiptId, tenant, proposalHash: p.hash, manifestHash: p.core.manifestHash, plan: p.plan,
      evidence: [ev], outcomes: perAction, constraints, blocksHash: p.blocksHash,
      challengePreimages: [store.challenges.get(ev.payload['challengeId'] as string)?.preimage], decidedAtMs: now(),
    };
    store.receipts.set(receiptId, receipt);
    signer.signJson(receipt as unknown as Record<string, unknown>, 'receipt+jwt').then((jws) => store.receiptJws.set(receiptId, jws));

    const outcome = approvedActions.length === 0 ? 'denied' : approvedActions.length === p.core.actions.length ? 'approved' : 'partial';
    p.status = 'decided';
    p.decision = { outcome, receipt: receiptId, ...(grantId ? { grant: grantId } : {}), outcomes: perAction };
    store.persistProposal(p);
    store.emit('proposal.decided', { proposalId: p.id, outcome, receipt: receiptId }, now());
    store.emit('receipt.signed', { receipt: receiptId, proposalHash: p.hash }, now());
    if (grantId) store.emit('grant.created', { grant: grantId, kind: p.plan.grantTemplate.kind }, now());
    void testEv;
    return { outcome, receipt_id: receiptId, grant_id: grantId ?? null, actions: perAction };
  }

  return { app, store, signer, issuer: opts.issuer, allowTestEvidence, admin };
}
