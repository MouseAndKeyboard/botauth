import { generateKeyPairSync, createPublicKey, sign as nodeSign, type JsonWebKey } from 'node:crypto';
import { hashJcs } from '@botauth/protocol';

/**
 * A software authenticator standing in for a passkey. Holds an EC P-256 private key; signs the
 * exact challenge bytes the broker issued (which commit to proposal + blocks + outcomes). Lets the
 * whole binding chain be exercised headlessly, no phone/WebAuthn ceremony. Prod uses @simplewebauthn.
 */
export class SoftwareAuthenticator {
  private constructor(public privatePem: string, public publicKeyJwk: JsonWebKey, public coseKeyHash: string) {}

  static generate(): SoftwareAuthenticator {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const publicKeyJwk = publicKey.export({ format: 'jwk' }) as JsonWebKey;
    const privatePem = privateKey.export({ format: 'pem', type: 'pkcs8' }) as string;
    const coseKeyHash = hashJcs(publicKeyJwk as Record<string, unknown>);
    return new SoftwareAuthenticator(privatePem, publicKeyJwk, coseKeyHash);
  }

  /** Sign the raw challenge bytes (base64url) → ECDSA P-256 / SHA-256, IEEE-P1363 encoding. */
  signChallenge(challengeB64: string): string {
    const bytes = Buffer.from(challengeB64, 'base64url');
    const sig = nodeSign('SHA256', bytes, { key: this.privatePem, dsaEncoding: 'ieee-p1363' });
    return sig.toString('base64url');
  }

  publicKeyObject() {
    return createPublicKey({ key: this.publicKeyJwk, format: 'jwk' });
  }
}
