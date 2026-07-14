import { ensureDeviceKey, signChallenge } from './crypto';

// ---- config (broker + endpoint bearer), paired via ?broker=&pair= ----------
const LS = { broker: 'botauth.broker', bearer: 'botauth.bearer', cred: 'botauth.cred' };

export function readPairingFromUrl(): void {
  const u = new URL(location.href);
  const broker = u.searchParams.get('broker');
  const pair = u.searchParams.get('pair');
  if (broker && pair) {
    localStorage.setItem(LS.broker, broker);
    localStorage.setItem(LS.bearer, pair);
    localStorage.removeItem(LS.cred); // fresh pairing → fresh credential
    u.searchParams.delete('broker'); u.searchParams.delete('pair');
    history.replaceState(null, '', u.pathname + u.search);
  }
}
export const broker = () => localStorage.getItem(LS.broker) ?? '';
export const bearer = () => localStorage.getItem(LS.bearer) ?? '';
export const credId = () => localStorage.getItem(LS.cred) ?? '';
export const isPaired = () => !!bearer();
export function unpair() { for (const k of Object.values(LS)) localStorage.removeItem(k); }

function hdr() { return { Authorization: `Bearer ${bearer()}`, 'content-type': 'application/json' }; }
async function j<T>(res: Response): Promise<T> { if (!res.ok) throw new Error(`${res.status} ${await res.text()}`); return res.json() as Promise<T>; }

/** Register this device's key as a credential (once per pairing). */
export async function ensureCredential(): Promise<void> {
  if (credId()) return;
  const { publicJwk } = await ensureDeviceKey();
  const r = await j<{ credentialId: string }>(await fetch(`${broker()}/v1/wallet/credentials`, { method: 'POST', headers: hdr(), body: JSON.stringify({ publicKeyJwk: publicJwk, kind: 'key-assertion' }) }));
  localStorage.setItem(LS.cred, r.credentialId);
}

// ---- types the wallet renders ---------------------------------------------
export interface Block { id: string; type: string; critical: boolean; body: Record<string, unknown> }
export interface Action { id: string; type: string; params: Record<string, unknown> }
export interface Solicitation {
  id: string; proposal: string; tier: string; risk: 'transaction' | 'session'; blocks: Block[];
  purpose: string; expires_at: string; created_at: string; actions: Action[];
  client: { name: string; verified: boolean }; service: { provider: string };
}
export interface Grant { id: string; provider: string; client: string; actions: { type: string; title: string }[]; calls: number }
export interface Client { id: string; name: string; paused: boolean; verified: boolean }
export interface Activity { type: string; at: number; data: Record<string, unknown> }
export interface WalletState { decider: { id: string; name: string }; credentials: { id: string }[]; grants: Grant[]; clients: Client[]; activity: Activity[] }

export const getState = () => fetch(`${broker()}/v1/wallet/state`, { headers: hdr() }).then((r) => j<WalletState>(r));
export const listSolicitations = () => fetch(`${broker()}/v1/wallet/solicitations`, { headers: hdr() }).then((r) => j<{ items: Solicitation[] }>(r)).then((x) => x.items);
export const revokeGrant = (id: string) => fetch(`${broker()}/v1/wallet/grants/${id}/revoke`, { method: 'POST', headers: hdr(), body: '{}' });
export const pauseClient = (id: string) => fetch(`${broker()}/v1/wallet/clients/${id}/pause`, { method: 'POST', headers: hdr(), body: '{}' });

type Outcome = { actionId: string; outcome: 'approved' | 'denied' };

async function prepare(sol: Solicitation, outcomes: Outcome[]) {
  return j<{ challengeId: string; challenge: string }>(await fetch(`${broker()}/v1/wallet/solicitations/${sol.id}/prepare`, {
    method: 'POST', headers: hdr(), body: JSON.stringify({ solicitation: sol.id, endpoint: 'self', credential: credId(), outcomes }),
  }));
}
async function submit(sol: Solicitation, type: string, outcomes: Outcome[], payload: Record<string, unknown>) {
  return fetch(`${broker()}/v1/wallet/solicitations/${sol.id}/decide`, {
    method: 'POST', headers: hdr(), body: JSON.stringify({ type, decider: 'self', endpoint: 'self', credential: credId(), createdAtMs: Date.now(), outcomes, payload }),
  });
}

/** Approve: sign the outcome-bound challenge with the device key. */
export async function approve(sol: Solicitation): Promise<Response> {
  const outcomes: Outcome[] = sol.actions.map((a) => ({ actionId: a.id, outcome: 'approved' }));
  const prep = await prepare(sol, outcomes);
  const signature = await signChallenge(prep.challenge);
  return submit(sol, 'core/key-assertion', outcomes, { challengeId: prep.challengeId, signature });
}

/** Decline: a tap is enough (a channel can only deny, never forge). */
export async function decline(sol: Solicitation): Promise<Response> {
  const outcomes: Outcome[] = sol.actions.map((a) => ({ actionId: a.id, outcome: 'denied' }));
  const prep = await prepare(sol, outcomes);
  return submit(sol, 'core/tap', outcomes, { challengeId: prep.challengeId });
}
