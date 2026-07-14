/**
 * Proves the gateway protects a PLAIN upstream that knows nothing about botauth. The upstream is a
 * bare Hono service with a /records/:id/delete route and zero auth. The gateway sits in front and
 * enforces approval offline. This is the "protect any endpoint, any stack" path.
 */
import { serve } from '@hono/node-server';
import { Hono } from 'hono';
import { createBroker } from '@botauth/broker';
import { createGateway } from '@botauth/gateway';
import { BotauthClient } from '@botauth/client';
import { SoftwareAuthenticator, TestDecider } from '@botauth/testkit';
import type { Manifest } from '@botauth/kernel';

const BROKER = 'http://localhost:4430';
const GATEWAY = 'http://localhost:4432';
let pass = 0, fail = 0;
const ok = (n: string, c: boolean, x?: unknown) => { if (c) { pass++; console.log(`  \x1b[32mok\x1b[0m   ${n}`); } else { fail++; console.log(`  \x1b[31mFAIL\x1b[0m ${n}`, x ?? ''); } };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function main() {
  // a plain upstream service — no botauth awareness at all
  let deleted: string[] = [];
  const upstream = new Hono();
  upstream.post('/records/:id/delete', (c) => { deleted.push(c.req.param('id')); return c.json({ deleted: c.req.param('id'), by: c.req.header('X-Botauth-Subject') ?? null }); });
  upstream.get('/health', (c) => c.text('ok')); // unprotected passthrough
  const upstreamServer = serve({ fetch: upstream.fetch, port: 4433 });

  const manifest: Manifest = {
    resource: GATEWAY, provider: 'Records Service',
    actions: [{ type: 'com.acme/delete-record', title: 'Delete a record', describe: 'Permanently delete record {{id}}', risk: 'high', sideEffects: 'irreversible', tier: 'core/transaction', singleUse: true, material: ['id'] }],
  };

  const broker = await createBroker({ issuer: BROKER, tenant: 'tnt_gw' });
  const brokerServer = serve({ fetch: broker.app.fetch, port: 4430 });
  const { deciderId } = broker.admin.enrollDecider('Op');
  const auth = SoftwareAuthenticator.generate();
  const { credentialId } = broker.admin.addCredential(deciderId, { publicKeyJwk: auth.publicKeyJwk as Record<string, unknown>, kind: 'key-assertion', coseKeyHash: auth.coseKeyHash });
  const { bearer } = broker.admin.addEndpoint(deciderId, 'core/wallet', { blockTypes: [], evidenceTypes: ['core/key-assertion'], maxPayloadBytes: 16384 });
  const { resourceId, resourceKey } = broker.admin.registerResource(manifest, deciderId);

  const gw = createGateway({
    broker: BROKER, resourceId, resourceKey, upstream: 'http://localhost:4433', pollMs: 80,
    routes: [{ method: 'POST', path: '/records/:id/delete', action: 'com.acme/delete-record', params: ['id'] }],
  });
  const gatewayServer = serve({ fetch: gw.app.fetch, port: 4432 });
  await gw.revocation.pollOnce();
  await sleep(150);

  // unprotected route passes straight through
  ok('unprotected route passes through the gateway', (await fetch(`${GATEWAY}/health`)).status === 200);

  // an unauthenticated delete is challenged (the plain upstream is never reached)
  const bare = await fetch(`${GATEWAY}/records/42/delete`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"id":"42"}' });
  ok('unapproved delete is blocked at the gateway (401)', bare.status === 401);
  ok('blocked delete never reached the upstream', deleted.length === 0);

  // the approved path: agent proposes → human approves → gateway forwards → upstream deletes once
  const agent = await BotauthClient.create(BROKER, { name: 'Cleanup Bot', softwareId: 'com.acme.cleanup' });
  const approve = new TestDecider({ broker: BROKER, endpointBearer: bearer, credentialId, auth, policy: 'approve-all' });
  const p = agent.act({ resource: GATEWAY, call: { url: `${GATEWAY}/records/42/delete`, method: 'POST' }, action: 'com.acme/delete-record', params: { id: '42' }, purpose: 'Delete the orphaned record #42' });
  await approve.approveNext();
  const r = await p;
  ok('approved delete forwarded and executed on the plain upstream', r.response?.status === 200 && deleted[0] === '42');
  ok('upstream saw the approved subject (X-Botauth-Subject)', !!(r.response?.body as { by?: string })?.by);

  // a second, independent approval for a different record
  const p2 = agent.act({ resource: GATEWAY, call: { url: `${GATEWAY}/records/7/delete`, method: 'POST' }, action: 'com.acme/delete-record', params: { id: '7' }, purpose: 'Delete record #7' });
  await approve.approveNext();
  const r2 = await p2;
  ok('scoped delete executed (id=7)', r2.response?.status === 200 && deleted.includes('7'));
  ok('two approvals → exactly two deletes on the upstream', deleted.length === 2);

  gw.stop(); brokerServer.close(); gatewayServer.close(); upstreamServer.close();
  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail === 0 ? 0 : 1);
}
main().catch((e) => { console.error(e); process.exit(1); });
