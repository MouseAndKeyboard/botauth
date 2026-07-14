// The wallet's "passkey": an ECDSA P-256 key held in the browser. WebCrypto ECDSA signatures are
// IEEE-P1363 (r||s), exactly what the broker's core/key-assertion verifier checks. The private key
// lives in IndexedDB and never leaves the device; in production this would be a real WebAuthn passkey.

const DB = 'botauth', STORE = 'keys', KEYID = 'device';

function idb(): Promise<IDBDatabase> {
  return new Promise((res, rej) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore(STORE);
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}
async function idbGet<T>(key: string): Promise<T | undefined> {
  const db = await idb();
  return new Promise((res, rej) => {
    const t = db.transaction(STORE, 'readonly').objectStore(STORE).get(key);
    t.onsuccess = () => res(t.result as T | undefined);
    t.onerror = () => rej(t.error);
  });
}
async function idbPut(key: string, val: unknown): Promise<void> {
  const db = await idb();
  return new Promise((res, rej) => {
    const t = db.transaction(STORE, 'readwrite').objectStore(STORE).put(val, key);
    t.onsuccess = () => res();
    t.onerror = () => rej(t.error);
  });
}

export function b64urlDecode(s: string): Uint8Array {
  const b = atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '='));
  return Uint8Array.from(b, (c) => c.charCodeAt(0));
}
export function b64urlEncode(bytes: ArrayBuffer): string {
  return btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

interface StoredKey { privateKey: CryptoKey; publicJwk: JsonWebKey }

export async function ensureDeviceKey(): Promise<{ publicJwk: JsonWebKey }> {
  const existing = await idbGet<StoredKey>(KEYID);
  if (existing) return { publicJwk: existing.publicJwk };
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  await idbPut(KEYID, { privateKey: pair.privateKey, publicJwk } satisfies StoredKey);
  return { publicJwk };
}

/** Sign the exact challenge bytes the broker issued (binds proposal + blocks + outcomes). */
export async function signChallenge(challengeB64: string): Promise<string> {
  const stored = await idbGet<StoredKey>(KEYID);
  if (!stored) throw new Error('no device key');
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, stored.privateKey, b64urlDecode(challengeB64) as unknown as ArrayBuffer);
  return b64urlEncode(sig);
}
