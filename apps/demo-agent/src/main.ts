/**
 * A headless demo agent. Auth disappears: it just says "do this sensitive thing, here's why",
 * and the SDK handles DCR + DPoP + propose → wait-for-human → mint → execute-once.
 */
import { BotauthClient } from '@botauth/client';

const BROKER = process.env['BROKER'] ?? 'http://localhost:4410';
const RESOURCE = process.env['RESOURCE'] ?? 'http://localhost:4412';

const agent = await BotauthClient.create(BROKER, { name: 'Refund Assistant', softwareId: 'com.acme.assistant' });

const result = await agent.act({
  resource: RESOURCE,
  call: { url: `${RESOURCE}/refunds`, method: 'POST' },
  action: 'com.acme/refund',
  params: { amount: { currency: 'AUD', amount: '42.00' }, customer: 'cus_demo' },
  purpose: 'Refund the duplicate charge on order #8842', timeoutMs: 60000,
});

console.log('outcome:', result.outcome);
console.log('resource said:', JSON.stringify(result.response?.body));
console.log('receipt:', result.receiptId);
process.exit(0);
