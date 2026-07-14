import { hashJcs, eventUri, newId } from '@botauth/protocol';
import type { Grant, ProposalCore, ReceiptBody, ChallengePreimage, DisplayBlock, Plan } from '@botauth/protocol';
import type { Decider, Manifest } from '@botauth/kernel';
import { type Persist, MemoryPersist, PersistMap } from './persist.js';

export interface ProposalRecord {
  id: string;
  tenant: string;
  core: ProposalCore;
  hash: string;
  plan: Plan;
  blocks: DisplayBlock[];
  blocksHash: string;
  status: 'pending' | 'decided' | 'expired' | 'canceled';
  solicitation: string;
  expiresAtMs: number;
  decision?: { outcome: 'approved' | 'denied' | 'partial'; receipt: string; grant?: string; outcomes: { actionId: string; outcome: string; reason?: string }[] };
}

export interface PendingChallenge {
  challengeId: string;
  solicitation: string;
  preimage: ChallengePreimage;
  outcomes: { actionId: string; outcome: 'approved' | 'denied' }[];
  expiresAtMs: number;
  used: boolean;
}

export interface ClientRecord { id: string; tenant: string; name: string; softwareId?: string; jwks: { keys: Record<string, unknown>[] }; paused: boolean }
export interface ResourceRecord { id: string; tenant: string; manifest: Manifest; manifestHash: string; key: string; responsibleDecider?: string }
export interface SpineEvent { seq: number; id: string; tenant: string; type: string; prev: string; hash: string; at: number; data: Record<string, unknown> }

type Sub = (e: SpineEvent) => void;
const id = <T>(j: unknown) => j as T;

export class Store {
  clients: PersistMap<ClientRecord>;
  resources: PersistMap<ResourceRecord>;
  deciders: PersistMap<Decider>;
  proposals: PersistMap<ProposalRecord>;
  grants: PersistMap<Grant>;
  receipts: PersistMap<ReceiptBody>;
  receiptJws: PersistMap<string>;
  challenges: PersistMap<PendingChallenge>;
  endpointsByBearer: PersistMap<string>;

  // single-use consume (keyed on grant, §6.1) + DPoP replay are enforcement state — must be durable
  revokedGrants: PersistMap<number>;
  pausedClients: PersistMap<number>;

  private events: SpineEvent[] = [];
  private heads = new Map<string, string>();
  private subs = new Set<Sub>();

  constructor(public tenant: string, private persist: Persist = new MemoryPersist()) {
    this.clients = new PersistMap<ClientRecord>(persist, 'clients', id);
    this.resources = new PersistMap<ResourceRecord>(persist, 'resources', id);
    this.deciders = new PersistMap<Decider>(persist, 'deciders', id);
    this.proposals = new PersistMap<ProposalRecord>(persist, 'proposals', id);
    this.grants = new PersistMap<Grant>(persist, 'grants', id);
    this.receipts = new PersistMap<ReceiptBody>(persist, 'receipts', id);
    this.receiptJws = new PersistMap<string>(persist, 'receiptJws', id);
    this.challenges = new PersistMap<PendingChallenge>(persist, 'challenges', id);
    this.endpointsByBearer = new PersistMap<string>(persist, 'endpointsByBearer', id);
    this.revokedGrants = new PersistMap<number>(persist, 'revokedGrants', id);
    this.pausedClients = new PersistMap<number>(persist, 'pausedClients', id);
    this.hydrate();
  }

  private hydrate(): void {
    for (const m of [this.clients, this.resources, this.deciders, this.proposals, this.grants, this.receipts, this.receiptJws, this.challenges, this.endpointsByBearer, this.revokedGrants, this.pausedClients]) m.hydrate();
    const evRows = this.persist.all('events').map((r) => r.value as SpineEvent).sort((a, b) => a.seq - b.seq);
    this.events = evRows;
    if (evRows.length) this.heads.set(this.tenant, evRows[evRows.length - 1]!.hash);
  }

  /** Re-persist an object after an in-place field mutation. */
  persistGrant(g: Grant): void { this.grants.set(g.id, g); }
  persistProposal(p: ProposalRecord): void { this.proposals.set(p.id, p); }
  persistClient(c: ClientRecord): void { this.clients.set(c.id, c); }
  persistDecider(d: Decider): void { this.deciders.set(d.id, d); }

  /** Append to the per-tenant hash chain, persist it, and fan out. */
  emit(type: string, data: Record<string, unknown>, at: number): SpineEvent {
    const prev = this.heads.get(this.tenant) ?? 'GENESIS';
    const seq = this.events.length + 1;
    const full = type.includes('/') ? type : `core/${type}`;
    const [ns, t] = full.split('/');
    const body = { seq, tenant: this.tenant, type: eventUri(ns!, t!), prev, at, data };
    const hash = hashJcs(body);
    const e: SpineEvent = { ...body, id: newId('event', at), hash };
    this.events.push(e);
    this.heads.set(this.tenant, hash);
    this.persist.put('events', String(seq), e);
    for (const s of this.subs) s(e);
    return e;
  }

  subscribe(fn: Sub): () => void { this.subs.add(fn); return () => this.subs.delete(fn); }
  allEvents(): SpineEvent[] { return [...this.events]; }
  head(): string { return this.heads.get(this.tenant) ?? 'GENESIS'; }

  verifyChain(): boolean {
    let prev = 'GENESIS';
    for (const e of this.events) {
      const body = { seq: e.seq, tenant: e.tenant, type: e.type, prev, at: e.at, data: e.data };
      if (hashJcs(body) !== e.hash) return false;
      prev = e.hash;
    }
    return true;
  }
}
