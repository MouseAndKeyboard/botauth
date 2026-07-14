import { randomBytes } from 'node:crypto';

// One ID prefix per noun (frozen). ULID-suffixed.
export const ID_PREFIX = {
  proposal: 'prp',
  action: 'act',
  solicitation: 'sol',
  evidence: 'evd',
  receipt: 'rcp',
  grant: 'grt',
  token: 'tok',
  decider: 'dcd',
  credential: 'crd',
  endpoint: 'end',
  client: 'cli',
  resource: 'res',
  tenant: 'tnt',
  event: 'evt',
  policy: 'pol',
  challenge: 'chl',
} as const;

export type Noun = keyof typeof ID_PREFIX;

const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

/** Monotonic-ish ULID: 48-bit ms timestamp + 80 bits randomness, Crockford base32. */
export function ulid(nowMs: number = Date.now()): string {
  let ts = nowMs;
  const time: string[] = [];
  for (let i = 9; i >= 0; i--) {
    time[i] = CROCKFORD[ts % 32]!;
    ts = Math.floor(ts / 32);
  }
  const rand = randomBytes(10);
  let bits = 0;
  let value = 0;
  const out: string[] = [];
  for (const byte of rand) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out.push(CROCKFORD[(value >>> bits) & 31]!);
    }
  }
  if (bits > 0) out.push(CROCKFORD[(value << (5 - bits)) & 31]!);
  return time.join('') + out.join('').slice(0, 16);
}

export function newId(noun: Noun, nowMs?: number): string {
  return `${ID_PREFIX[noun]}_${ulid(nowMs)}`;
}

const PREFIXES = new Set(Object.values(ID_PREFIX));
export function idNoun(id: string): Noun | null {
  const p = id.split('_', 1)[0];
  if (p && PREFIXES.has(p as never)) {
    return (Object.keys(ID_PREFIX) as Noun[]).find((k) => ID_PREFIX[k] === p) ?? null;
  }
  return null;
}
