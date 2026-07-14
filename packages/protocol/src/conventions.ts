// Frozen conventions (Class A). Changing any of these breaks the fleet.
// The neutral namespace `az` is permanent and must never contain the product name.

export const PROTOCOL_MAJOR = 1 as const;
export const NEUTRAL_NS = 'az' as const;

// Domain separators for the challenge preimage (§3.4). Product-name-free.
export const DOMAIN_DECISION = 'az/1/decision' as const;
export const DOMAIN_ENROLL = 'az/1/enroll' as const;
export const DOMAIN_PAIR = 'az/1/pair' as const;

// Custom claim + event prefixes.
export const CLAIM_PREFIX = 'az_' as const;
export const EVENT_URI_PREFIX = 'urn:az:evt:' as const;

// Limits.
export const PURPOSE_MAX = 280;
export const BINDING_MESSAGE_MAX = 64;
export const NONCE_MIN = 8;
export const TTL_MIN = 30;
export const TTL_MAX = 900;
export const TTL_DEFAULT = 180;

// Token TTL guidance (seconds). Deny-set/staleness math keys off az_risk, not these.
export const TOKEN_TTL = {
  transaction: 300,
  session: 900,
  bearer: 600,
} as const;

// Risk classes (closed) — verifier/staleness/TTL key on these.
export type RiskClass = 'transaction' | 'session';

// Event URI helper.
export const eventUri = (ns: string, type: string) => `${EVENT_URI_PREFIX}${ns}/${type}`;
