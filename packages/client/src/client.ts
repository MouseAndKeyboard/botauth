import { randomBytes } from 'node:crypto';
import { DpopKey } from './dpop.js';

export interface ActResult {
  outcome: 'approved' | 'denied' | 'partial' | 'expired';
  proposalId: string;
  grantId?: string;
  receiptId?: string;
  response?: { status: number; body: unknown };
}

/** The agent-side SDK. Auth (DCR, DPoP, propose→wait→mint→call) disappears from agent code. */
export class BotauthClient {
  private clientId?: string;
  private constructor(public broker: string, public key: DpopKey, public opts: { name: string; softwareId?: string }) {}

  get id(): string { return this.clientId ?? ''; }

  /** Mint a fresh token from a (standing) grant. */
  async mint(grantId: string): Promise<string> {
    const res = await this.signed('POST', `${this.broker}/v1/grants/${grantId}/tokens`, {});
    if (!res.ok) throw new Error(`mint failed: ${res.status} ${await res.text()}`);
    return ((await res.json()) as any).access_token;
  }

  static async create(broker: string, opts: { name: string; softwareId?: string }): Promise<BotauthClient> {
    const key = await DpopKey.generate();
    const c = new BotauthClient(broker.replace(/\/$/, ''), key, opts);
    await c.register();
    return c;
  }

  private async register(): Promise<void> {
    const res = await fetch(`${this.broker}/v1/agent/clients`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ client_name: this.opts.name, software_id: this.opts.softwareId, jwks: { keys: [this.key.publicJwk] } }),
    });
    const body = await res.json() as any;
    this.clientId = body.client_id;
  }

  private async signed(method: string, url: string, body?: unknown, token?: string): Promise<Response> {
    const headers: Record<string, string> = { 'content-type': 'application/json', DPoP: await this.key.proof(method, url, token) };
    if (this.clientId) headers['Client-Id'] = this.clientId;
    if (token) headers['Authorization'] = `DPoP ${token}`;
    return fetch(url, { method, headers, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
  }

  /** Full loop: propose a sensitive action, wait for the human, mint a token, execute once. */
  async act(req: { resource: string; call: { url: string; method: string; path?: string }; action: string; params: Record<string, unknown>; purpose: string; timeoutMs?: number }): Promise<ActResult> {
    // 1. propose
    const propRes = await this.signed('POST', `${this.broker}/v1/proposals`, {
      protocol: 1, resource: req.resource, purpose: req.purpose, nonce: randomBytes(9).toString('base64url'),
      actions: [{ type: req.action, params: req.params }],
    });
    if (!propRes.ok) throw new Error(`propose failed: ${propRes.status} ${await propRes.text()}`);
    const prop = await propRes.json() as any;
    const proposalId: string = prop.proposal.id;

    // 2. wait for the human's decision
    const deadline = Date.now() + (req.timeoutMs ?? 15000);
    let decision: { outcome: string; grant_id: string | null; receipt: string } | null = null;
    while (Date.now() < deadline) {
      const s = await (await fetch(`${this.broker}/v1/proposals/${proposalId}`)).json() as any;
      if (s.proposal.status === 'decided') { decision = { outcome: s.decision.outcome, grant_id: s.decision.grant_id, receipt: s.decision.receipt_id }; break; }
      if (s.proposal.status === 'expired') return { outcome: 'expired', proposalId };
      await new Promise((r) => setTimeout(r, 150));
    }
    if (!decision) return { outcome: 'expired', proposalId };
    if (!decision.grant_id) return { outcome: 'denied', proposalId, receiptId: decision.receipt };

    // 3. mint a single-use, DPoP-bound token scoped to the approved action
    const mintRes = await this.signed('POST', `${this.broker}/v1/grants/${decision.grant_id}/tokens`, {});
    if (!mintRes.ok) throw new Error(`mint failed: ${mintRes.status} ${await mintRes.text()}`);
    const token: string = ((await mintRes.json()) as any).access_token;

    // 4. execute once, presenting the token + a fresh DPoP proof (the agent restates nothing else)
    const callUrl = req.call.url;
    const callRes = await this.signed(req.call.method, callUrl, req.params, token);
    return {
      outcome: decision.outcome as ActResult['outcome'], proposalId, grantId: decision.grant_id, receiptId: decision.receipt,
      response: { status: callRes.status, body: await callRes.json().catch(() => null) },
    };
  }

  /** Attempt a call with a token you already hold (used to prove revocation blocks re-use). */
  async callWith(token: string, method: string, url: string, body: Record<string, unknown>): Promise<{ status: number; body: unknown }> {
    const res = await this.signed(method, url, body, token);
    return { status: res.status, body: await res.json().catch(() => null) };
  }
}
