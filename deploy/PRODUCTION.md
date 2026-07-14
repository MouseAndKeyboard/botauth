# Deploying botauth to production

Goal: a broker you deploy once to a managed host and never babysit, protecting your endpoints
through a gateway. Target here: **Fly.io** (git-push-style deploy, auto-TLS, persistent volume,
auto-restart). Railway / Render / Cloud Run work the same way — one container + one volume.

## Architecture

```
  agent ──DPoP──▶  gateway (in front of your API)  ──forwards approved──▶  your endpoints
                        │  verifies token OFFLINE (JWKS + revocation)
                        ▼
                     broker  ◀──approve on your phone──  wallet (PWA, WebCrypto passkey)
                   (durable SQLite on a volume; the only thing you host)
```

You host **the broker** (always) and **the gateway** (in front of your endpoints). The wallet is a
static PWA you can host anywhere (or run locally to start). Your actual API needs **zero changes** —
the gateway sits in front of it.

## 1. Deploy the broker

```bash
cd botauth
fly launch --copy-config --dockerfile ./Dockerfile --name botauth-broker   # uses deploy/fly.toml
fly volumes create botauth_data --size 1                                    # durable state
fly secrets set \
  ISSUER=https://botauth-broker.fly.dev \
  ADMIN_KEY=$(openssl rand -hex 24) \
  WALLET_ORIGIN=https://your-wallet-host        # the origin your wallet is served from
fly deploy
```

`ISSUER` **must** be the public https URL (it goes into every token's `iss`, and the guard/gateway
verify against it). `DB_PATH=/data/botauth.db` (set in `fly.toml`) puts durable state on the volume:
grants, the single-use spent-set, revocations, receipts, the hash chain, and the signing key all
survive restarts and redeploys (proven by `pnpm persist`).

## 2. Provision your resource

Write a manifest describing the actions you want gated (plain language + risk), then:

```bash
BROKER=https://botauth-broker.fly.dev ADMIN_KEY=<the one you set> \
  WALLET_URL=https://your-wallet-host \
  npx tsx scripts/provision.ts ./my-manifest.json
# → prints RESOURCE_ID, RESOURCE_KEY, and a pairing link
```

Open the pairing link once in the wallet — it self-registers a passkey on your device.

## 3. Put the gateway in front of your endpoints

Deploy the gateway (same repo, different start command) between the internet and your API:

```bash
# env for the gateway service:
BROKER=https://botauth-broker.fly.dev
RESOURCE_ID=res_...            # from provisioning
RESOURCE_KEY=rk_...            # from provisioning (secret)
UPSTREAM=http://your-api:3000  # your real service
ROUTES='[{"method":"POST","path":"/records/:id/delete","action":"com.acme/delete-record","params":["id"]}]'
# start:  pnpm --filter @botauth/gateway start
```

Routes you list are gated (require an approved token, verified offline); everything else passes
through untouched. Your service receives approved calls with `X-Botauth-Grant` / `X-Botauth-Subject`
/ `X-Botauth-Action` headers so it knows who approved what. **If your API is Node/Hono**, you can
skip the gateway and use `requireApproval()` middleware directly instead.

## 4. Point your agent at the gateway

The agent SDK does DCR + DPoP + propose → wait → mint → call. Any request to a gated route now
buzzes your phone; you approve; the call executes exactly once.

## Upgrades

- **Broker / code:** `fly deploy` (or git push on Railway). The volume persists, so grants,
  revocations, and the signing key carry over. Zero-downtime on Fly with a second machine.
- **Protocol:** it's versioned (`/v1`, additive-only). New capabilities are new vocabulary items
  and optional fields — old guards keep working (fail-closed on anything they don't know). A
  breaking change would be `/v2` served alongside `/v1`.

## Production hardening checklist

**Done (in this build):**
- [x] Durable state (SQLite on a volume) — survives restart (`pnpm persist`)
- [x] Persisted signing key — no key-rotation surprise on restart
- [x] Single-use consume keyed on grant; DPoP replay set (durable)
- [x] Revocation propagates to the gateway (~1s), enforced offline
- [x] CORS lockable to the wallet origin; admin plane gated by `ADMIN_KEY`
- [x] TLS (automatic on Fly/Railway/Render)

**Do before high-value / multi-user traffic:**
- [ ] **Real WebAuthn** — swap the WebCrypto passkey stand-in for `@simplewebauthn` (the registered
      `core/webauthn` evidence slot) for phishing-resistant device binding.
- [ ] **Multi-instance** — if you scale the broker past one machine, move the spent-set + DPoP-replay
      set to a shared store (Postgres/Redis) behind the same `Persist` port. Single instance is fine
      for low/medium volume (Fly `min_machines_running = 1`).
- [ ] **Enrollment second factor** — bind a new credential with an out-of-band code, not just the
      pairing link (§6.10 of KERNEL-ARCHITECTURE.md).
- [ ] **Ops** — rate-limit the agent + admin planes, back up the volume (`fly volumes snapshots`),
      alert on `action.blocked` / repeated `evidence_rejected`, rotate the signing key periodically.
- [ ] **Key custody** — for the highest bar, move signing to a KMS behind the `Signer` port.
