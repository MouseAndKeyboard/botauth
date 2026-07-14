// The five open vocabularies. One grammar: {ns}/{type}. Reverse-DNS ns or reserved `core`.
// Versioning is a since_protocol field on the entry, never a suffix in the id.
// Every lookup fails closed: unknown id → throws UnknownVocabError (invariant #2).

export const VOCAB_ID = /^(?:core|[a-z0-9]([a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+)\/[a-z0-9]([a-z0-9._-]*[a-z0-9])?$/;

export function assertVocabId(id: string): void {
  if (!VOCAB_ID.test(id)) throw new Error(`invalid vocab id (want {ns}/{type}): ${id}`);
}

export class UnknownVocabError extends Error {
  constructor(public kind: VocabKind, public id: string) {
    super(`unknown ${kind} type: ${id}`);
    this.name = 'UnknownVocabError';
  }
}

export type VocabKind = 'action' | 'evidence' | 'block' | 'constraint' | 'event';

export interface VocabEntry {
  id: string;
  kind: VocabKind;
  since_protocol: number;
  /** evidence-only: cryptographic strength 0..4 (used by tier min-strength). */
  strength?: number;
  /** block-only: whether unknown-critical fails closed (all core blocks are renderable). */
  meta?: Record<string, unknown>;
}

class Registry {
  private byId = new Map<string, VocabEntry>();
  constructor(public kind: VocabKind) {}
  register(entry: Omit<VocabEntry, 'kind'>): void {
    assertVocabId(entry.id);
    this.byId.set(entry.id, { ...entry, kind: this.kind });
  }
  has(id: string): boolean {
    return this.byId.has(id);
  }
  /** Fail-closed lookup. */
  get(id: string): VocabEntry {
    const e = this.byId.get(id);
    if (!e) throw new UnknownVocabError(this.kind, id);
    return e;
  }
  list(): VocabEntry[] {
    return [...this.byId.values()];
  }
}

export const registries = {
  action: new Registry('action'),
  evidence: new Registry('evidence'),
  block: new Registry('block'),
  constraint: new Registry('constraint'),
  event: new Registry('event'),
} as const;

// ---- v1 core vocabulary (the frozen seed sets) -----------------------------

// Evidence (strength 0..4). webauthn = user-verified passkey; key-assertion = a raw
// EC key signing the exact challenge (used headlessly + for non-WebAuthn deciders);
// tap = deny-only, no crypto; test.stub = CI only, tokens carry env:'test'.
registries.evidence.register({ id: 'core/webauthn', since_protocol: 1, strength: 4 });
registries.evidence.register({ id: 'core/key-assertion', since_protocol: 1, strength: 4 });
registries.evidence.register({ id: 'core/tap', since_protocol: 1, strength: 0 });
registries.evidence.register({ id: 'core/policy', since_protocol: 1, strength: 2 });
registries.evidence.register({ id: 'core/test-stub', since_protocol: 1, strength: 4, meta: { testOnly: true } });

// Display blocks (6 core). agent_note is the only agent-authored one; quarantined.
for (const id of ['core/text', 'core/amount', 'core/key-value', 'core/action-list', 'core/agent-note', 'core/risk-note']) {
  registries.block.register({ id, since_protocol: 1 });
}

// Constraints (point-in-time enforced at resource; cumulative enforced at mint).
for (const id of ['core/single-use', 'core/expiry', 'core/amount-max', 'core/param-equals', 'core/velocity', 'core/count-max']) {
  registries.constraint.register({ id, since_protocol: 1 });
}

// Events (one merged catalog; the revocation feed is a subset of these).
for (const id of [
  'core/proposal.created', 'core/proposal.routed', 'core/proposal.solicited',
  'core/evidence.added', 'core/proposal.decided', 'core/receipt.signed',
  'core/grant.created', 'core/grant.suspended', 'core/grant.resumed',
  'core/grant.revoked', 'core/grant.expired', 'core/grant.exhausted',
  'core/token.minted', 'core/token.spent', 'core/token.rejected',
  'core/action.executed', 'core/action.blocked',
  'core/client.paused', 'core/client.resumed',
  'core/credential.registered', 'core/endpoint.paired',
]) {
  registries.event.register({ id, since_protocol: 1 });
}

// Actions are tenant/resource-declared in manifests; no core action types are seeded
// except a demo namespace used by tests, registered by the demo, not here.
