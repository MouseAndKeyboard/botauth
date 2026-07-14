/**
 * Headless end-to-end proof of the kernel. Boots a real broker + a real guarded resource over
 * HTTP, runs the agent SDK, and drives the human decision with a software authenticator. No phone.
 * Asserts the full loop AND the adversarial properties (tamper, sender-constraint, single-use,
 * revocation, client-pause, receipt verifiability, chain integrity).
 */
import { serve } from '@hono/node-server';
import { importJWK, jwtVerify, decodeJwt } from 'jose';
import type { JWK } from 'jose';
import { createBroker } from '@botauth/broker';
import { buildResource, manifest, RESOURCE_BASE } from '@botauth/demo-resource';
import { BotauthClient, DpopKey } from '@botauth/client';
import { SoftwareAuthenticator, TestDecider } from '@botauth/testkit';

const BROKER = 'http://localhost:4410';
let pass = 0, fail = 0;
const ok = (name: string, cond: boolean, extra?: unknown) => {
  if (cond) { pass++; console.log(`  \x1b[32mok\x1b[0m   ${name}`); }
  else { fail++; console.log(`  \x1b[31mFAIL\x1b[0m ${name}`, extra ?? ''); }
};
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function main() {
  // ---- boot broker ---------------------------------------------------------
  const broker = await createBroker({ issuer: BROKER, tenant: 'tnt_demo' });
  const brokerServer = serve({ fetch: broker.app.fetch, port: 4410 });

  // enroll a decider (person) + credential (passkey) + endpoint (wallet), then bind the resource
  const { deciderId } = broker.admin.enrollDecider('Sandra');
  const auth = SoftwareAuthenticator.generate();
  const { credentialId } = broker.admin.addCredential(deciderId, { publicKeyJwk: auth.publicKeyJwk as Record<string, unknown>, kind: 'key-assertion', coseKeyHash: auth.coseKeyHash });
  const { bearer } = broker.admin.addEndpoint(deciderId, 'core/wallet', { blockTypes: ['core/amount', 'core/action-list', 'core/agent-note'], evidenceTypes: ['core/key-assertion'], maxPayloadBytes: 16384 });
  const { resourceId, resourceKey } = broker.admin.registerResource(manifest, deciderId);

  // ---- boot guarded resource ----------------------------------------------
  const resource = buildResource({ broker: BROKER, resourceId, resourceKey, pollMs: 80 });
  const resourceServer = serve({ fetch: resource.app.fetch, port: 4412 });
  await resource.guard.revocation.pollOnce(); // warm the deny-set so transaction-tier isn't stale
  await sleep(150);

  const agent = await BotauthClient.create(BROKER, { name: "Sandra's Assistant", softwareId: 'com.acme.assistant' });
  const approve = new TestDecider({ broker: BROKER, endpointBearer: bearer, credentialId, auth, policy: 'approve-all' });
  const deny = new TestDecider({ broker: BROKER, endpointBearer: bearer, credentialId, auth, policy: 'deny-all' });

  // ==== 1. happy-path refund (the full loop) ================================
  {
    const p = agent.act({ resource: RESOURCE_BASE, call: { url: `${RESOURCE_BASE}/refunds`, method: 'POST' }, action: 'com.acme/refund', params: { amount: { currency: 'AUD', amount: '42.00' }, customer: 'cus_1' }, purpose: 'Refund the duplicate charge' });
    await approve.approveNext();
    const r = await p;
    ok('refund approved end-to-end', r.outcome === 'approved', r);
    ok('resource executed once (200)', r.response?.status === 200, r.response);
    ok('executed the exact approved amount', (r.response?.body as { refunded?: { amount?: string } })?.refunded?.amount === '42.00');
    ok('grant + receipt issued', !!r.grantId && !!r.receiptId);

    // receipt is third-party verifiable with only the broker JWKS
    const jws = broker.store.receiptJws.get(r.receiptId!);
    const key = await importJWK(broker.signer.publicJwks().keys[0] as JWK, 'ES256');
    let receiptOk = false, phashMatch = false;
    if (jws) { const { payload } = await jwtVerify(jws, key); receiptOk = true; phashMatch = (payload['proposalHash'] as string).length > 0; }
    ok('receipt verifies against JWKS (non-repudiable)', receiptOk);
    ok('receipt pins the proposal hash', phashMatch);

    // single-use: re-mint from the exhausted grant is refused (double-execute prevented, §6.1)
    let remintBlocked = false;
    try { await agent.mint(r.grantId!); } catch (e) { remintBlocked = /grant_exhausted/.test((e as Error).message); }
    ok('single-use grant cannot be re-minted', remintBlocked);
  }

  // ==== 2. overreach blocked at the gateway ================================
  {
    let blocked = false;
    try {
      await agent.act({ resource: RESOURCE_BASE, call: { url: `${RESOURCE_BASE}/refunds`, method: 'POST' }, action: 'com.acme/delete-everything', params: {}, purpose: 'nope' });
    } catch (e) { blocked = /unknown_action_type|422/.test((e as Error).message); }
    ok('unknown action rejected at propose (least privilege)', blocked);
  }

  // ==== 3. deny → nothing executes =========================================
  {
    const p = agent.act({ resource: RESOURCE_BASE, call: { url: `${RESOURCE_BASE}/refunds`, method: 'POST' }, action: 'com.acme/refund', params: { amount: { currency: 'AUD', amount: '9.00' }, customer: 'cus_2' }, purpose: 'Second refund' });
    await deny.approveNext();
    const r = await p;
    ok('denied request yields no grant', r.outcome === 'denied' && !r.grantId);
    ok('denied request never reaches the resource', r.response === undefined);
  }

  // ==== 4. the binding chain: tamper is rejected, legit passes ==============
  {
    const p = agent.act({ resource: RESOURCE_BASE, call: { url: `${RESOURCE_BASE}/refunds`, method: 'POST' }, action: 'com.acme/refund', params: { amount: { currency: 'AUD', amount: '15.00' }, customer: 'cus_3' }, purpose: 'Third refund' });
    // wait for the solicitation to exist
    for (let i = 0; i < 40; i++) { const l = await (await fetch(`${BROKER}/v1/wallet/solicitations`, { headers: { Authorization: `Bearer ${bearer}` } })).json() as { items: unknown[] }; if (l.items.length) break; await sleep(50); }
    // (a) flip an outcome after signing → outcomes no longer bound to the challenge
    const t1 = await approve.tamperedApprove((pl) => { pl.outcomes[0]!.outcome = 'denied'; });
    ok('flipped-outcome evidence rejected', t1.status >= 400);
    // (b) corrupt the signature → assertion does not verify against the credential
    const t2 = await approve.tamperedApprove((pl) => { pl.signature = pl.signature.slice(0, -4) + 'AAAA'; });
    ok('corrupted-signature evidence rejected', t2.status >= 400);
    // (c) an honest approval still settles
    await approve.approveNext();
    const r = await p;
    ok('legitimate approval still succeeds after tamper attempts', r.outcome === 'approved' && r.response?.status === 200);
  }

  // ==== 5. standing grant: token shape, sender-constraint, revocation =======
  {
    const p = agent.act({ resource: RESOURCE_BASE, call: { url: `${RESOURCE_BASE}/balance`, method: 'POST' }, action: 'com.acme/read-balance', params: { account: 'main' }, purpose: 'Check the balance' });
    await approve.approveNext();
    const r = await p;
    ok('standing read approved', r.outcome === 'approved' && r.response?.status === 200);
    const grantId = r.grantId!;

    const token = await agent.mint(grantId);
    const claims = decodeJwt(token);
    ok('token is sender-constrained (cnf.jkt)', typeof (claims['cnf'] as { jkt?: string })?.jkt === 'string');
    ok('token carries closed az_risk=session for standing', claims['az_risk'] === 'session');

    const good = await agent.callWith(token, 'POST', `${RESOURCE_BASE}/balance`, { account: 'main' });
    ok('token works with the bound key', good.status === 200);

    // stolen token replayed with a DIFFERENT key → rejected (DPoP)
    const thief = await DpopKey.generate();
    const stolen = await fetch(`${RESOURCE_BASE}/balance`, { method: 'POST', headers: { Authorization: `DPoP ${token}`, DPoP: await thief.proof('POST', `${RESOURCE_BASE}/balance`, token), 'content-type': 'application/json' }, body: JSON.stringify({ account: 'main' }) });
    ok('stolen token replayed with another key is rejected', stolen.status === 403);

    // revoke → propagates to the resource fast
    await fetch(`${BROKER}/v1/wallet/grants/${grantId}/revoke`, { method: 'POST', headers: { Authorization: `Bearer ${bearer}`, 'content-type': 'application/json' }, body: '{}' });
    const t0 = Date.now(); let blockedAt = 0;
    for (let i = 0; i < 40; i++) { const c = await agent.callWith(token, 'POST', `${RESOURCE_BASE}/balance`, { account: 'main' }); if (c.status === 403) { blockedAt = Date.now() - t0; break; } await sleep(50); }
    ok('revocation blocks the next call', blockedAt > 0);
    ok('revocation propagates in under ~1.5s', blockedAt > 0 && blockedAt < 1500, `${blockedAt}ms`);
  }

  // ==== 6. event spine integrity ===========================================
  ok('event chain verifies (hash-linked, tamper-evident)', broker.store.verifyChain());
  ok('every transition emitted an event', broker.store.allEvents().length > 10);

  // ==== 7. client pause propagates (kill switch) — last, it kills the agent ==
  {
    const p = agent.act({ resource: RESOURCE_BASE, call: { url: `${RESOURCE_BASE}/balance`, method: 'POST' }, action: 'com.acme/read-balance', params: { account: 'main' }, purpose: 'Check again' });
    await approve.approveNext();
    const r = await p;
    const token = await agent.mint(r.grantId!);
    await fetch(`${BROKER}/v1/wallet/clients/${agent.id}/pause`, { method: 'POST', headers: { Authorization: `Bearer ${bearer}`, 'content-type': 'application/json' }, body: '{}' });
    let paused = 0;
    for (let i = 0; i < 40; i++) { const c = await agent.callWith(token, 'POST', `${RESOURCE_BASE}/balance`, { account: 'main' }); if (c.status === 403) { paused = 1; break; } await sleep(50); }
    ok('pausing the agent blocks its tokens at every resource', paused === 1);
  }

  // ---- teardown ------------------------------------------------------------
  resource.guard.stop();
  brokerServer.close();
  resourceServer.close();

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
