/**
 * One-shot provisioning against a running (hosted) broker. Registers your resource from a manifest,
 * enrolls you as the decider, creates a wallet endpoint, and prints the resourceKey (for your guard
 * or gateway) plus the pairing link (open it in the wallet once).
 *
 *   BROKER=https://broker.example ADMIN_KEY=... WALLET_URL=https://wallet.example \
 *     npx tsx scripts/provision.ts ./my-manifest.json
 */
import { readFileSync } from 'node:fs';

const BROKER = need('BROKER');
const ADMIN_KEY = need('ADMIN_KEY');
const WALLET_URL = process.env['WALLET_URL'];
const manifestPath = process.argv[2];
if (!manifestPath) { console.error('usage: provision.ts <manifest.json>'); process.exit(1); }
const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));

function need(k: string): string { const v = process.env[k]; if (!v) { console.error(`missing env ${k}`); process.exit(1); } return v; }
const hdr = { 'content-type': 'application/json', 'X-Admin-Key': ADMIN_KEY };
async function post(path: string, body: unknown) {
  const r = await fetch(`${BROKER}${path}`, { method: 'POST', headers: hdr, body: JSON.stringify(body) });
  if (!r.ok) { console.error(`${path} → ${r.status}: ${await r.text()}`); process.exit(1); }
  return r.json() as Promise<any>;
}

const decider = await post('/v1/admin/deciders', { name: process.env['DECIDER_NAME'] ?? 'You' });
const resource = await post('/v1/admin/resources', { manifest, responsibleDecider: decider.deciderId });
const endpoint = await post(`/v1/admin/deciders/${decider.deciderId}/endpoints`, { kind: 'core/wallet', walletUrl: WALLET_URL });

console.log(`
✓ provisioned "${manifest.provider}"

  RESOURCE_ID   ${resource.resourceId}
  RESOURCE_KEY  ${resource.resourceKey}     ← give this to your guard/gateway (keep it secret)

  Pair your wallet (open once):
  ${endpoint.pairUrl ?? '(set WALLET_URL to get a pairing link) endpoint bearer: ' + endpoint.bearer}
`);
