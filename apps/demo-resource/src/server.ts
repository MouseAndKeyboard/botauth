/**
 * `botauth dev` — a single-process dev harness. Boots the broker + a guarded resource, enrolls a
 * decider with a software authenticator, and auto-approves incoming solicitations (the authenticator
 * signs the real outcome-bound challenge — the binding is genuine, only the human tap is scripted).
 * Point the demo agent at it. Prod splits these into separate services with a real wallet.
 */
import { serve } from '@hono/node-server';
import { createBroker } from '@botauth/broker';
import { SoftwareAuthenticator, TestDecider } from '@botauth/testkit';
import { buildResource, manifest, RESOURCE_BASE } from './resource.js';

const BROKER = process.env['BROKER'] ?? 'http://localhost:4410';

const broker = await createBroker({ issuer: BROKER, tenant: 'tnt_dev' });
serve({ fetch: broker.app.fetch, port: 4410 });

const { deciderId } = broker.admin.enrollDecider('Dev Human');
const auth = SoftwareAuthenticator.generate();
const { credentialId } = broker.admin.addCredential(deciderId, { publicKeyJwk: auth.publicKeyJwk as Record<string, unknown>, kind: 'key-assertion', coseKeyHash: auth.coseKeyHash });
const { bearer } = broker.admin.addEndpoint(deciderId, 'core/wallet', { blockTypes: ['core/amount', 'core/action-list', 'core/agent-note'], evidenceTypes: ['core/key-assertion'], maxPayloadBytes: 16384 });
const { resourceId, resourceKey } = broker.admin.registerResource(manifest, deciderId);

const resource = buildResource({ broker: BROKER, resourceId, resourceKey, pollMs: 300 });
serve({ fetch: resource.app.fetch, port: 4412 });

const WALLET = process.env['WALLET'] ?? 'http://localhost:4413';
const auto = process.env['AUTO'] === '1';
if (auto) {
  const decider = new TestDecider({ broker: BROKER, endpointBearer: bearer, credentialId, auth, policy: 'approve-all' });
  setInterval(() => void decider.processPending().catch(() => {}), 250);
} else {
  void credentialId; // the real wallet self-registers its own credential on pairing
}

const pairUrl = `${WALLET}/?frame=1&broker=${encodeURIComponent(BROKER)}&pair=${bearer}`;
console.log(`botauth dev up:
  broker    ${BROKER}
  resource  ${RESOURCE_BASE}  (POST /refunds, POST /balance)
  approver  ${auto ? 'AUTO (software authenticator, dev only)' : 'the wallet — open the pairing link below'}

${auto ? '' : `Pair the wallet:  ${pairUrl}\n`}Run the agent:    BROKER=${BROKER} pnpm --filter @botauth/demo-agent start`);
