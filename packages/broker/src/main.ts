/**
 * Production broker entrypoint. Everything via env — deploy once, never manage it.
 *
 *   PORT=8080                     the port to listen on
 *   ISSUER=https://broker.example the public https URL (goes into every token's `iss`)
 *   DB_PATH=/data/botauth.db      durable SQLite file on a persistent volume (omit = in-memory)
 *   TENANT=tnt_prod               tenant id (stable; keep it constant across restarts)
 *   WALLET_ORIGIN=https://wallet.example   lock CORS to your wallet (omit = reflect, dev only)
 *   ADMIN_KEY=<random secret>     gates the admin plane (provisioning). Set this in production.
 */
import { serve } from '@hono/node-server';
import { createBroker } from './app.js';

const port = Number(process.env['PORT'] ?? 4400);
const issuer = process.env['ISSUER'] ?? `http://localhost:${port}`;

const broker = await createBroker({
  issuer,
  tenant: process.env['TENANT'] ?? 'tnt_main',
  ...(process.env['DB_PATH'] ? { dbPath: process.env['DB_PATH'] } : {}),
  ...(process.env['WALLET_ORIGIN'] ? { walletOrigin: process.env['WALLET_ORIGIN'] } : {}),
  ...(process.env['ADMIN_KEY'] ? { adminKey: process.env['ADMIN_KEY'] } : {}),
});

serve({ fetch: broker.app.fetch, port });
console.log(`botauth broker · :${port} · issuer=${issuer} · db=${process.env['DB_PATH'] ?? 'in-memory'} · admin=${process.env['ADMIN_KEY'] ? 'gated' : 'OPEN (dev)'}`);
if (!process.env['DB_PATH']) console.warn('⚠  no DB_PATH — state is in-memory and will be LOST on restart. Set DB_PATH for production.');
if (!process.env['ADMIN_KEY']) console.warn('⚠  no ADMIN_KEY — the admin/provisioning plane is unauthenticated. Set ADMIN_KEY for production.');
