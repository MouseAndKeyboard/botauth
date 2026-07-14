import { SignJWT, jwtVerify, exportJWK, importJWK, calculateJwkThumbprint, generateKeyPair, decodeProtectedHeader } from 'jose';
import type { JWK } from 'jose';
import type { Signer } from '@botauth/kernel';
import { hashBytes, b64url, sha256 } from '@botauth/protocol';

export interface BrokerKeys { kid: string; privateJwk: Record<string, unknown>; publicJwk: Record<string, unknown> }

export async function generateBrokerKeys(kid = 'k1'): Promise<BrokerKeys> {
  const { privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true });
  const privateJwk = { ...(await exportJWK(privateKey)), kid, alg: 'ES256' } as Record<string, unknown>;
  const publicJwk = { ...(await exportJWK(publicKey)), kid, alg: 'ES256' } as Record<string, unknown>;
  return { kid, privateJwk, publicJwk };
}

/** Load the signing key from durable storage, or generate + persist it once. Without this a
 *  restart regenerates keys and every issued token/receipt becomes unverifiable. */
export async function loadOrGenerateKeys(store: { getMeta(k: string): string | undefined; setMeta(k: string, v: string): void }): Promise<BrokerKeys> {
  const existing = store.getMeta('signingKey');
  if (existing) return JSON.parse(existing) as BrokerKeys;
  const keys = await generateBrokerKeys();
  store.setMeta('signingKey', JSON.stringify(keys));
  return keys;
}

export async function makeSigner(keys: BrokerKeys, issuer: string): Promise<Signer> {
  const priv = await importJWK(keys.privateJwk as unknown as JWK, 'ES256');
  return {
    kid: keys.kid,
    async signJwt(claims, extraHeader) {
      return new SignJWT(claims as Record<string, unknown>)
        .setProtectedHeader({ alg: 'ES256', kid: keys.kid, typ: 'at+jwt', ...(extraHeader ?? {}) })
        .sign(priv);
    },
    async signJson(payload, typ) {
      return new SignJWT(payload)
        .setProtectedHeader({ alg: 'ES256', kid: keys.kid, typ })
        .setIssuedAt()
        .setIssuer(issuer)
        .sign(priv);
    },
    publicJwks() {
      return { keys: [keys.publicJwk] };
    },
  };
}

export interface DpopCheck { htm: string; htu: string; jkt: string; jti: string; ath?: string }

/** Verify a DPoP proof and return its bound key thumbprint + claims (RFC 9449). */
export async function verifyDpop(proof: string, opts: { htm: string; htu: string; ath?: string; nowSec: number }): Promise<DpopCheck> {
  const header = decodeProtectedHeader(proof);
  if (header.typ !== 'dpop+jwt' || !header.jwk) throw new Error('dpop: bad header');
  const key = await importJWK(header.jwk as JWK, 'ES256');
  const { payload } = await jwtVerify(proof, key, { clockTolerance: 5 });
  if (payload['htm'] !== opts.htm) throw new Error('dpop: htm mismatch');
  if (payload['htu'] !== opts.htu) throw new Error('dpop: htu mismatch');
  const iat = payload['iat'] as number;
  if (Math.abs(opts.nowSec - iat) > 300) throw new Error('dpop: iat skew');
  if (opts.ath && payload['ath'] !== opts.ath) throw new Error('dpop: ath mismatch');
  const jkt = await calculateJwkThumbprint(header.jwk as JWK);
  return { htm: opts.htm, htu: opts.htu, jkt, jti: payload['jti'] as string, ath: payload['ath'] as string | undefined };
}

/** ath = base64url(sha256(access token)) per RFC 9449. */
export function ath(token: string): string {
  return b64url(sha256(token));
}
export { hashBytes };
