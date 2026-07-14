/**
 * Standalone gateway. Deploy it in front of your API and it protects the routes you name — any
 * stack, no code change to your service. All config via env:
 *
 *   PORT=8080  BROKER=https://broker.example  UPSTREAM=http://localhost:3000
 *   RESOURCE_ID=res_...  RESOURCE_KEY=rk_...
 *   ROUTES='[{"method":"POST","path":"/records/:id/delete","action":"com.acme/delete","params":["id"]}]'
 */
import { serve } from '@hono/node-server';
import { createGateway } from './gateway.js';

const env = (k: string, required = true): string => {
  const v = process.env[k];
  if (!v && required) { console.error(`missing env ${k}`); process.exit(1); }
  return v ?? '';
};

const gw = createGateway({
  broker: env('BROKER'),
  resourceId: env('RESOURCE_ID'),
  resourceKey: env('RESOURCE_KEY'),
  upstream: env('UPSTREAM'),
  routes: JSON.parse(env('ROUTES')),
  ...(process.env['ISSUER'] ? { issuer: process.env['ISSUER'] } : {}),
});

const port = Number(process.env['PORT'] ?? 8080);
serve({ fetch: gw.app.fetch, port });
console.log(`botauth-gateway on :${port} → ${env('UPSTREAM')} (broker ${env('BROKER')})`);
