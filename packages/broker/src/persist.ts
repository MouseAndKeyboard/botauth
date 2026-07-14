import { DatabaseSync } from 'node:sqlite';

// Durable persistence behind the store. Synchronous (node:sqlite is sync), so nothing in the
// kernel becomes async. One SQLite file on a persistent volume = the whole broker's durable state:
// grants, the single-use spent-set, revocations, receipts, the event chain, and the signing key.

export interface Persist {
  put(table: string, id: string, value: unknown): void;
  del(table: string, id: string): void;
  all(table: string): { id: string; value: unknown }[];
  getMeta(key: string): string | undefined;
  setMeta(key: string, value: string): void;
  close?(): void;
}

/** In-memory: no durability. Used by tests + the e2e (behaves exactly as before). */
export class MemoryPersist implements Persist {
  private meta = new Map<string, string>();
  put(): void {}
  del(): void {}
  all(): { id: string; value: unknown }[] { return []; }
  getMeta(k: string): string | undefined { return this.meta.get(k); }
  setMeta(k: string, v: string): void { this.meta.set(k, v); }
}

/** Durable SQLite. `node:sqlite` is built into Node 22+, zero external deps. */
export class SqlitePersist implements Persist {
  private db: DatabaseSync;
  constructor(path: string) {
    this.db = new DatabaseSync(path);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('CREATE TABLE IF NOT EXISTS kv (tbl TEXT, id TEXT, json TEXT, PRIMARY KEY (tbl, id));');
    this.db.exec('CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);');
  }
  put(table: string, id: string, value: unknown): void {
    this.db.prepare('INSERT OR REPLACE INTO kv (tbl, id, json) VALUES (?, ?, ?)').run(table, id, JSON.stringify(value));
  }
  del(table: string, id: string): void {
    this.db.prepare('DELETE FROM kv WHERE tbl = ? AND id = ?').run(table, id);
  }
  all(table: string): { id: string; value: unknown }[] {
    const rows = this.db.prepare('SELECT id, json FROM kv WHERE tbl = ?').all(table) as { id: string; json: string }[];
    return rows.map((r) => ({ id: r.id, value: JSON.parse(r.json) }));
  }
  getMeta(k: string): string | undefined {
    const row = this.db.prepare('SELECT v FROM meta WHERE k = ?').get(k) as { v: string } | undefined;
    return row?.v;
  }
  setMeta(k: string, v: string): void {
    this.db.prepare('INSERT OR REPLACE INTO meta (k, v) VALUES (?, ?)').run(k, v);
  }
  close(): void { this.db.close(); }
}

/** A Map that writes through to durable storage on set/delete, and hydrates on boot. */
export class PersistMap<V> extends Map<string, V> {
  constructor(private persist: Persist, private table: string, private de?: (json: unknown) => V) {
    super();
  }
  hydrate(): void {
    if (!this.de) return;
    for (const row of this.persist.all(this.table)) super.set(row.id, this.de(row.value));
  }
  set(k: string, v: V): this {
    super.set(k, v);
    this.persist.put(this.table, k, v);
    return this;
  }
  delete(k: string): boolean {
    const r = super.delete(k);
    this.persist.del(this.table, k);
    return r;
  }
  /** Re-persist after an in-place mutation of a stored object. */
  save(k: string): void {
    const v = super.get(k);
    if (v !== undefined) this.persist.put(this.table, k, v);
  }
}
