import type { SoftwareAuthenticator } from './authenticator.js';

export type ApprovalPolicy = 'approve-all' | 'deny-all' | ((action: { actionId: string; type: string }) => boolean);

/**
 * Drives the decision plane like the wallet would: list solicitations, declare per-action
 * outcomes, get the outcome-bound challenge, sign it with the authenticator, submit evidence.
 * CI's human-in-the-loop, fully scriptable.
 */
export class TestDecider {
  constructor(
    private cfg: { broker: string; endpointBearer: string; credentialId: string; auth: SoftwareAuthenticator; policy?: ApprovalPolicy },
  ) {}

  private decide(action: { actionId: string; type: string }): 'approved' | 'denied' {
    const p = this.cfg.policy ?? 'approve-all';
    if (p === 'approve-all') return 'approved';
    if (p === 'deny-all') return 'denied';
    return p(action) ? 'approved' : 'denied';
  }

  private hdr() { return { Authorization: `Bearer ${this.cfg.endpointBearer}`, 'content-type': 'application/json' }; }

  /** Approve/deny every pending solicitation once. Returns how many it acted on. */
  async processPending(): Promise<number> {
    const list = await (await fetch(`${this.cfg.broker}/v1/wallet/solicitations`, { headers: this.hdr() })).json() as any;
    let n = 0;
    for (const sol of list.items ?? []) {
      const outcomes = (sol.actions as { id: string; type: string }[]).map((a) => ({ actionId: a.id, outcome: this.decide({ actionId: a.id, type: a.type }) }));
      // 1. prepare → outcome-bound challenge
      const prep = await (await fetch(`${this.cfg.broker}/v1/wallet/solicitations/${sol.id}/prepare`, {
        method: 'POST', headers: this.hdr(), body: JSON.stringify({ solicitation: sol.id, endpoint: 'self', credential: this.cfg.credentialId, outcomes }),
      })).json() as any;
      // 2. sign the exact challenge (binds proposal + blocks + outcomes)
      const signature = this.cfg.auth.signChallenge(prep.challenge);
      // 3. submit evidence
      await fetch(`${this.cfg.broker}/v1/wallet/solicitations/${sol.id}/decide`, {
        method: 'POST', headers: this.hdr(),
        body: JSON.stringify({ type: 'core/key-assertion', decider: 'self', endpoint: 'self', credential: this.cfg.credentialId, createdAtMs: Date.now(), outcomes, payload: { challengeId: prep.challengeId, signature } }),
      });
      n++;
    }
    return n;
  }

  /** Poll+process until at least one solicitation is handled or timeout. */
  async approveNext(timeoutMs = 5000): Promise<boolean> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if ((await this.processPending()) > 0) return true;
      await new Promise((r) => setTimeout(r, 100));
    }
    return false;
  }

  /** Submit a tampered signature/outcome to prove the binding holds (returns the broker's response). */
  async tamperedApprove(mutate: (payload: { challengeId: string; signature: string; outcomes: { actionId: string; outcome: string }[]; challenge: string }) => void): Promise<Response> {
    const list = await (await fetch(`${this.cfg.broker}/v1/wallet/solicitations`, { headers: this.hdr() })).json() as any;
    const sol = list.items[0];
    const outcomes = (sol.actions as { id: string }[]).map((a) => ({ actionId: a.id, outcome: 'approved' as const }));
    const prep = await (await fetch(`${this.cfg.broker}/v1/wallet/solicitations/${sol.id}/prepare`, {
      method: 'POST', headers: this.hdr(), body: JSON.stringify({ solicitation: sol.id, endpoint: 'self', credential: this.cfg.credentialId, outcomes }),
    })).json() as any;
    const p = { challengeId: prep.challengeId, signature: this.cfg.auth.signChallenge(prep.challenge), outcomes: outcomes as { actionId: string; outcome: string }[], challenge: prep.challenge };
    mutate(p);
    return fetch(`${this.cfg.broker}/v1/wallet/solicitations/${sol.id}/decide`, {
      method: 'POST', headers: this.hdr(),
      body: JSON.stringify({ type: 'core/key-assertion', decider: 'self', endpoint: 'self', credential: this.cfg.credentialId, createdAtMs: Date.now(), outcomes: p.outcomes, payload: { challengeId: p.challengeId, signature: p.signature } }),
    });
  }
}
