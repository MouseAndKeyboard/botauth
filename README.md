# botauth

**Human-in-the-loop authorization for autonomous agents.** An untrusted agent can *propose* a
sensitive action (pay an invoice, issue a refund, deploy, delete a record, send an email); a person
approves that one action on their device with a passkey; the agent gets a short-lived, single-use,
sender-constrained token scoped to exactly that action; the resource verifies it **offline** and
executes once. Revocation propagates to resources by push in under a second.

The name is cosmetic. The neutral namespace baked into the crypto (`az/1/decision`, `az_*` claims,
`urn:az:evt:`) never contains the product name, so renaming is a find-and-replace.

## The two one-liners

```ts
// Resource — add the middleware, keep your handler
app.post('/refunds', guard.requireApproval({
  action: 'com.acme/refund',
  scope: (b) => ({ amount: b.amount, customer: b.customer }),   // display = enforcement
}), refundHandler)                                              // runs only on a valid, scoped, unspent, unrevoked token

// Agent — auth disappears
const r = await agent.act({
  resource, call: { url: `${resource}/refunds`, method: 'POST' },
  action: 'com.acme/refund', params: { amount: { currency: 'AUD', amount: '42.00' }, customer: 'cus_1' },
  purpose: 'Refund the duplicate charge',
})   // propose → wait for the human → mint → execute once
```

## Packages

| Package | Role |
|---|---|
| `@botauth/protocol` | **The frozen core.** JCS canonicalization + hashing, the one challenge preimage (`approvalChallenge`), token claims, the five open vocabularies (fail-closed), tier registry, errors. Zero runtime deps. |
| `@botauth/kernel` | Pure decision logic over ports: `Router` (+ `SoloHumanRouter`), block composer, proposal normalizer, token-claim builder. |
| `@botauth/broker` | The trust anchor: in-memory store + hash-chained event spine, ES256 signer, evidence verifiers, and the agent/decision/resource/admin HTTP planes. |
| `@botauth/guard` | Resource middleware `requireApproval()` + the offline verifier (sig · DPoP `cnf.jkt` · scope-match · grant-keyed single-use · revocation). |
| `@botauth/gateway` | A standalone reverse proxy that enforces botauth in front of **any** upstream (Python, Go, Rails, legacy) — protect endpoints with zero code change to your service. |
| `@botauth/client` | Agent SDK: DCR + DPoP + `act()` (propose → wait → mint → call). |
| `@botauth/testkit` | Software authenticator (stands in for a passkey) + a scriptable `TestDecider` — CI's human-in-the-loop. |
| `@botauth/wallet` | The citizen's approval PWA (React 19). A **WebCrypto passkey** held in IndexedDB signs the outcome-bound challenge; renders the broker-composed display blocks (fail-loud on unknown critical). Speaks `/v1/wallet` only. |
| `apps/demo-*` | A guarded refund resource + a headless agent + a `botauth dev` harness. |

## Run it

```bash
pnpm install
pnpm test          # frozen-core golden vectors (17 assertions)
pnpm e2e           # full headless loop over real HTTP (23 assertions)
pnpm persist       # durability: state survives a broker restart (9 assertions)
pnpm gateway-test  # gateway protects a plain, botauth-unaware upstream (7 assertions)
pnpm test:all      # all of the above
pnpm typecheck

# interactive with the real wallet (phone-approval flow):
pnpm demo &                         # broker + guarded resource, prints a pairing link
pnpm wallet &                       # the PWA on http://localhost:4413
#  → open the printed pairing link (it self-registers a WebCrypto passkey)
BROKER=http://localhost:4410 pnpm --filter @botauth/demo-agent start
#  → the wallet buzzes; hold to authorize; the agent's refund executes

# fully headless auto-approver (no wallet), for scripts:
AUTO=1 pnpm demo &
BROKER=http://localhost:4410 pnpm --filter @botauth/demo-agent start
```

## What the e2e proves (23 assertions)

The full loop end to end, plus the adversarial properties: the receipt is third-party verifiable
against the JWKS; a single-use grant can't be re-minted (no double-execute); an unknown action is
rejected at the gateway; a denial never reaches the resource; a flipped outcome **or** a corrupted
signature is rejected (the binding chain holds) while a legitimate approval still succeeds; a token
sender-constrained to the agent's key is rejected when replayed with a different key; revocation
blocks the next call in under ~1.5s; the event chain verifies (tamper-evident); and pausing the
agent blocks its tokens at every resource.

## Production

Deploy the broker once to a managed host (Fly/Railway/Render), put the gateway in front of your
endpoints, provision from a manifest, pair the wallet. Durable state on a SQLite volume survives
restarts and redeploys. Full guide + hardening checklist: **[deploy/PRODUCTION.md](deploy/PRODUCTION.md)**.

```bash
fly launch --copy-config --dockerfile ./Dockerfile     # deploy/fly.toml
fly volumes create botauth_data --size 1
fly secrets set ISSUER=https://botauth-broker.fly.dev ADMIN_KEY=$(openssl rand -hex 24) WALLET_ORIGIN=...
fly deploy
npx tsx scripts/provision.ts ./my-manifest.json        # → RESOURCE_KEY + pairing link
```

## Design

The reconciled design bible — frozen contracts, seams, 17 security fixes, per-feature insertion
paths, v1 cut-line — is `../wa-ai-id/docs/KERNEL-ARCHITECTURE.md`. This repo is its M0–M5.
Every one of the 15 roadmap features (policy engine, multi-channel, friction tiers, N-of-M,
sessions, marketplace, analytics, preview, reputation, consumer inbox, standard, insurance,
delegation, SIEM, dashboard) is designed to slot in at a seam with no breaking kernel change.
