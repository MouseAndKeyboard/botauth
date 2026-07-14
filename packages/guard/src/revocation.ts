/**
 * Resource-side revocation cache. Polls the broker's bounded snapshot (SSE in prod; the
 * serverless profile uses this short-poll). Keeps a small deny-set; entries evict on grant
 * expiry so the set never grows unbounded (§3.8).
 */
export interface RevocationSnapshot {
  seq: number;
  revoked_grants: { grantId: string; until: number }[];
  paused_clients: { clientId: string; until: number }[];
}

export class RevocationCache {
  private revoked = new Map<string, number>();
  private paused = new Map<string, number>();
  private lastContactMs = 0;
  private timer?: ReturnType<typeof setInterval>;

  constructor(
    private opts: { snapshotUrl: string; resourceKey: string; intervalMs?: number; now?: () => number },
  ) {}

  async pollOnce(): Promise<void> {
    const res = await fetch(this.opts.snapshotUrl, { headers: { Authorization: `Bearer ${this.opts.resourceKey}` } });
    if (!res.ok) return;
    const snap = (await res.json()) as RevocationSnapshot;
    this.revoked = new Map(snap.revoked_grants.map((r) => [r.grantId, r.until]));
    this.paused = new Map(snap.paused_clients.map((p) => [p.clientId, p.until]));
    this.lastContactMs = (this.opts.now ?? Date.now)();
  }

  start(): void {
    void this.pollOnce();
    this.timer = setInterval(() => void this.pollOnce(), this.opts.intervalMs ?? 500);
    if (typeof this.timer === 'object' && 'unref' in this.timer) (this.timer as { unref(): void }).unref();
  }
  stop(): void { if (this.timer) clearInterval(this.timer); }

  isGrantRevoked(g: string): boolean { return this.revoked.has(g); }
  isClientPaused(c: string): boolean { return this.paused.has(c); }
  lastContactSec(): number { return Math.floor(this.lastContactMs / 1000); }
  staleFor(): number { return this.lastContactMs === 0 ? Infinity : ((this.opts.now ?? Date.now)() - this.lastContactMs) / 1000; }
}
