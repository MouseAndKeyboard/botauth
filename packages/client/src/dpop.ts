import { SignJWT, exportJWK, generateKeyPair, importJWK, calculateJwkThumbprint } from 'jose';
import type { JWK, KeyLike } from 'jose';
import { createHash, randomUUID } from 'node:crypto';

const b64url = (b: Uint8Array) => Buffer.from(b).toString('base64url');

/** The agent's DPoP key (sender-constraint). Private key never leaves the agent (§1). */
export class DpopKey {
  private constructor(public priv: KeyLike, public publicJwk: JWK, public jkt: string) {}
  static async generate(): Promise<DpopKey> {
    const { privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true });
    const publicJwk = { ...(await exportJWK(publicKey)), alg: 'ES256' } as JWK;
    const jkt = await calculateJwkThumbprint(publicJwk);
    return new DpopKey(privateKey, publicJwk, jkt);
  }
  static async fromJwk(privateJwk: JWK, publicJwk: JWK): Promise<DpopKey> {
    const priv = (await importJWK(privateJwk, 'ES256')) as KeyLike;
    const jkt = await calculateJwkThumbprint(publicJwk);
    return new DpopKey(priv, publicJwk, jkt);
  }
  async proof(htm: string, htu: string, accessToken?: string): Promise<string> {
    const claims: Record<string, unknown> = { htm, htu, jti: randomUUID() };
    if (accessToken) claims['ath'] = b64url(new Uint8Array(createHash('sha256').update(accessToken).digest()));
    return new SignJWT(claims).setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk: this.publicJwk }).setIssuedAt().sign(this.priv);
  }
}
