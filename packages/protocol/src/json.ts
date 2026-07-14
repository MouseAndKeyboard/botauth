import { createHash } from 'node:crypto';

/**
 * RFC 8785 (JCS) canonicalization, restricted to the kernel's frozen rules:
 * object keys sorted by UTF-16 code unit, arrays in order, strings NFC + JSON-escaped,
 * numbers MUST be finite integers (hashed payloads never carry floats — timestamps are
 * epoch-ms integers, money is a decimal string, never a float). Throws on violation so
 * a non-canonicalizable value can never be silently hashed differently by two parties.
 */
export function canonicalize(value: unknown): string {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') {
    const n = value as number;
    if (!Number.isFinite(n) || !Number.isInteger(n)) {
      throw new Error(`canonicalize: non-integer number in hashed payload: ${n}`);
    }
    return String(n);
  }
  if (t === 'string') return JSON.stringify((value as string).normalize('NFC'));
  if (t === 'bigint') return (value as bigint).toString();
  if (Array.isArray(value)) {
    return '[' + value.map((v) => canonicalize(v)).join(',') + ']';
  }
  if (t === 'object') {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort(); // default JS sort = UTF-16 code unit order = JCS order
    const parts = keys.map((k) => JSON.stringify(k.normalize('NFC')) + ':' + canonicalize(obj[k]));
    return '{' + parts.join(',') + '}';
  }
  throw new Error(`canonicalize: unsupported type ${t}`);
}

export function b64url(buf: Uint8Array): string {
  return Buffer.from(buf).toString('base64url');
}

export function sha256(input: string | Uint8Array): Uint8Array {
  return new Uint8Array(createHash('sha256').update(input).digest());
}

/** Self-describing hash string over the JCS canonical form: "sha256:<b64url>". */
export function hashJcs(value: unknown): string {
  return 'sha256:' + b64url(sha256(canonicalize(value)));
}

/** Self-describing hash over raw bytes (for pre-serialized blocks). */
export function hashBytes(bytes: string | Uint8Array): string {
  return 'sha256:' + b64url(sha256(bytes));
}
