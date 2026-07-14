/**
 * Durability proof. Boots a broker backed by a SQLite file, runs a real approval + revocation,
 * then KILLS it and boots a fresh broker on the same file — asserting grants, the revocation
 * deny-set, the signing key, and the hash chain all survived the restart. Without persistence a
 * restart wipes all of this (replay/double-spend window + every issued token becomes unverifiable).
 */
import { serve } from '@hono/node-server';
import { existsSync, rmSync } from 'node:fs';
import { importJWK, jwtVerify } from 'jose';
import type { JWK } from 'jose';
import { createBroker } from '@botauth/broker';
import { buildResource, manifest, RESOURCE_BASE } from '@botauth/demo-resource';
import { BotauthClient } from '@botauth/client';
import { SoftwareAuthenticator, TestDecider } from '@botauth/testkit';

const BROKER = 'http://localhost:4420';
const DB = '/private/tmp/claude-501/-Users-nef-projects-hackathon-cyber/aebf3a84-473a-4594-b185-b2a1a514d396/scratchpad/persist-test.db';
let pass = 0, fail = 0;
const ok = (n: string, c: boolean, x?: unknown) => { if (c) { pass++; console.log(`  \x1b[32mok\x1b[0m   ${n}`); } else { fail++; console.log(`  \x1b[31mFAIL\x1b[0m ${n}`, x ?? ''); } };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function main() {
  for (const f of [DB, DB + '-wal', DB + '-shm']) if (existsSync(f)) rmSync(f);

  // ---- boot #1 (durable) ---------------------------------------------------
  const b1 = await createBroker({ issuer: BROKER, tenant: 'tnt_persist', dbPath: DB });
  let server = serve({ fetch: b1.app.fetch, port: 4420 });
  const { deciderId } = b1.admin.enrollDecider('Sandra');
  const auth = SoftwareAuthenticator.generate();
  const { credentialId } = b1.admin.addCredential(deciderId, { publicKeyJwk: auth.publicKeyJwk as Record<string, unknown>, kind: 'key-assertion', coseKeyHash: auth.coseKeyHash });
  const { bearer } = b1.admin.addEndpoint(deciderId, 'core/wallet', { blockTypes: [], evidenceTypes: ['core/key-assertion'], maxPayloadBytes: 16384 });
  const { resourceId, resourceKey } = b1.admin.registerResource(manifest, deciderId);

  const resource = buildResource({ broker: BROKER, resourceId, resourceKey, pollMs: 80 });
  const resourceServer = serve({ fetch: resource.app.fetch, port: 4412 });
  await resource.guard.revocation.pollOnce();
  await sleep(150);

  const agent = await BotauthClient.create(BROKER, { name: 'Assistant', softwareId: 'com.acme.a' });
  const approve = new TestDecider({ broker: BROKER, endpointBearer: bearer, credentialId, auth, policy: 'approve-all' });

  // a standing grant + a live token, then revoke it
  const p = agent.act({ resource: RESOURCE_BASE, call: { url: `${RESOURCE_BASE}/balance`, method: 'POST' }, action: 'com.acme/read-balance', params: { account: 'main' }, purpose: 'Check balance' });
  await approve.approveNext();
  const r = await p;
  const grantId = r.grantId!;
  const token = await agent.mint(grantId);
  ok('pre-restart: token works', (await agent.callWith(token, 'POST', `${RESOURCE_BASE}/balance`, { account: 'main' })).status === 200);
  await fetch(`${BROKER}/v1/wallet/grants/${grantId}/revoke`, { method: 'POST', headers: { Authorization: `Bearer ${bearer}`, 'content-type': 'application/json' }, body: '{}' });
  const pubKey1 = JSON.stringify(b1.signer.publicJwks());
  const chainLen1 = b1.store.allEvents().length;

  // ---- KILL broker #1, boot #2 on the SAME file ----------------------------
  await new Promise<void>((res) => server.close(() => res()));
  const b2 = await createBroker({ issuer: BROKER, tenant: 'tnt_persist', dbPath: DB });
  server = serve({ fetch: b2.app.fetch, port: 4420 });
  await sleep(150);

  // ---- assertions: everything survived -------------------------------------
  ok('grant survived the restart', !!b2.store.grants.get(grantId));
  ok('grant is still revoked after restart', b2.store.grants.get(grantId)?.status === 'revoked');
  ok('revocation deny-set survived', b2.store.revokedGrants.has(grantId));
  ok('signing key survived (JWKS identical)', JSON.stringify(b2.signer.publicJwks()) === pubKey1);

  // the token minted by broker #1 still verifies against broker #2's key (key persisted)
  let tokenStillVerifies = false;
  try { await jwtVerify(token, await importJWK(b2.signer.publicJwks().keys[0] as JWK, 'ES256'), { issuer: BROKER, audience: resourceId }); tokenStillVerifies = true; } catch { /* */ }
  ok('token from before restart still verifies (no key rotation surprise)', tokenStillVerifies);

  ok('event chain survived and still verifies', b2.store.verifyChain() && b2.store.allEvents().length === chainLen1);

  // end-to-end: the revocation still blocks the call after restart (guard now polling broker #2)
  let blocked = false;
  for (let i = 0; i < 30; i++) { if ((await agent.callWith(token, 'POST', `${RESOURCE_BASE}/balance`, { account: 'main' })).status === 403) { blocked = true; break; } await sleep(50); }
  ok('revocation still enforced end-to-end after restart', blocked);

  // the reloaded broker is fully functional: a fresh approval works
  const agent2 = await BotauthClient.create(BROKER, { name: 'Assistant2', softwareId: 'com.acme.b' });
  const p2 = agent2.act({ resource: RESOURCE_BASE, call: { url: `${RESOURCE_BASE}/balance`, method: 'POST' }, action: 'com.acme/read-balance', params: { account: 'main' }, purpose: 'Check again' });
  await approve.approveNext();
  ok('reloaded broker mints + executes a fresh approval', (await p2).response?.status === 200);

  resource.guard.stop();
  await new Promise<void>((res) => server.close(() => res()));
  resourceServer.close();
  for (const f of [DB, DB + '-wal', DB + '-shm']) if (existsSync(f)) rmSync(f);
  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail === 0 ? 0 : 1);
}
main().catch((e) => { console.error(e); process.exit(1); });
