# Pharmigo Backend — Round 7 Fix Report (2026-12-19)

Branch `fix/round7`. Tests: `npm test` 18/18 pass; `node test/boot-smoke.mjs`
boots the real server on a throwaway Postgres (PGlite) and passes end-to-end
(signup → idempotent repeat → 401 without token → school sync with token →
PIN stripped). No secret values in this report.

## Critical findings fixed
1. **Unauthenticated multi-tenant sync (C1).** `/api/db/sync`, `/api/db/update`,
   `/api/lan-sync/*`, `/api/restaurant/*` (except public menu/QR order),
   `/api/school/*`, `/api/shopigo/*` now require a tenant credential
   (`src/auth.js`): tenant-session JWT (domain claim), user JWT, super-admin
   JWT, or the tenant's stored license key as Bearer (Restaurant client).
   Tenant comes from the credential; conflicting `?tenant=` → 403; no/invalid
   token → 401. `ALLOW_LEGACY_UNAUTH_SYNC=1` is a logged rollout grace for
   pre-Round-7 clients — remove it after web deploys.
2. **Backdoors removed.** Hardcoded `mba786` master bypass in master auth and
   `/api/auth/login` deleted; master secret is env-only (`MBA_ADMIN_SECRET`),
   timing-safe compared; body/query secrets no longer accepted for master
   endpoints. Magic license keys `PHARM-RENEW-30D/1Y` (partner-enterprise for
   anyone) removed.
3. **Forgeable license signatures.** Signing salt moved to env `MBA_SAAS_SALT`.
   Legacy source-shipped salt is honoured only when the key exactly matches
   the `license_key` stored for that domain. Legacy `PHARM-` checksum keys
   likewise require a stored match. Rotate: set `MBA_SAAS_SALT`, reissue keys.
4. **JWT secret fail-closed.** No hardcoded fallback; production refuses to
   boot without `JWT_SECRET` (>= 32 chars).
5. **Fake tenants (school Round-6).** `/api/saas/status` no longer
   auto-registers unknown domains; unknown tenant → `{exists:false,
   status:'not_found'}`. `licenseKey` removed from all public status
   responses. `/api/license/cloud-status` unknown HWID no longer returns
   `status:'active'` (now locked/unactivated).
6. **Two-slug signup (cc9c bug).** Demo signup reuses the slug when the domain
   row is an auto-registered placeholder or the same owner (phone) claimed
   it; suffix only on genuine collision. Repeat signup by the same owner is
   idempotent and never overwrites the existing password.
7. **Recovery.** Recovery keys are single-use: after a recovery-key password
   reset the key rotates and the new key is returned once. OTPs are DB-backed,
   hashed, attempt-capped, single-use (were in-memory plaintext). Password
   minimum raised 4 → 8. Verified recovery for a registered domain with no
   cloud account now provisions the first admin server-side (closes the
   hardcoded-fallback lockout risk from the web fix).
8. **PII leak.** `/api/saas/tenant-profile` returns phone/email only to the
   tenant's own token or master. `/api/licenses` list is master-only;
   validate responses no longer return full license rows.
9. **Credential stripping.** Sync writes and reads strip plaintext credential
   fields (`password`, `pin`, `financialPin`, …) server-side; hashed variants
   (`passwordHash`, `pinHash`) are preserved for offline login.
10. **CRUD tenant scoping.** Legacy Pharmigo CRUD (products, batches,
    customers, suppliers, sales, purchases, expenses, narcotics) now requires
    a user JWT and scopes every query by the token's `tenant_id`; body
    `tenant_id` is ignored (master excepted).
11. **Cross-tenant overwrite via sync-batch.** Composite `(tenant_id, id)`
    keys for school/shopigo/restaurant tables (guarded migrations in
    `db.js`); ON CONFLICT targets updated.
12. **Rate limiting** on login, tenant login, recovery, OTP requests
    (5/hour), signup, license validate/activate, QR orders, desktop
    trial/activate, admin login, AI endpoints.
13. **AI endpoints gated.** `/api/ai/*` requires tenant auth (settings
    read/write, copilot, TTS, test-key) — previously anyone could overwrite a
    tenant's AI keys or spend the owner's env keys.
14. **CORS** restricted to `*.mbasofthub.com`, `*.pages.dev`, localhost, plus
    `CORS_ORIGINS` env. `/api/server-info` blocked for public IPs.
15. **Seed** no longer creates known passwords/license key: env or random
    printed once.
16. **Audit log** entries for login success/failure, tenant login, password
    reset, admin provisioning, OTP send/verify, sync writes, legacy-grace use.

## Client compatibility
- `verify-tenant-login` now returns `token` (alias of `tenantToken`) — the
  Round-7 Pharmigo web reads `token`; before this it never stored a token.
- Signup returns `tenantToken`/`token` + trial `licenseKey` so new tenants
  can sync immediately.
- Restaurant's license-key Bearer is accepted when it matches the stored key.
- **School web still sends no token** on `/api/school/sync|update` (its login
  discards `tenantToken`). Until the school web attaches it, run the backend
  with `ALLOW_LEGACY_UNAUTH_SYNC=1` or school cloud sync will 401 (app stays
  usable offline; no data loss). School fix needed: store `d.tenantToken` at
  login (localStorage) and send `Authorization: Bearer …` in dataService
  cloud fetches.

## Owner env actions (Railway) before/at deploy
1. `JWT_SECRET` (>= 32 chars, `openssl rand -hex 32`) — **server will not
   boot in production without it.** Rotating logs everyone out once.
2. `MBA_ADMIN_SECRET` — long random; master endpoints stay locked without it.
   The old `mba786` shortcut no longer works anywhere.
3. `MBA_SAAS_SALT` — new random value; then reissue customer license keys
   (pre-rotation keys keep working only while stored on their domain row).
4. `RESEND_API_KEY` + verified sender domain (`RESEND_FROM`) — without it
   Email OTP stays unavailable and recovery relies on keys.
5. Deploy order: web Round-7 builds first (they send tokens), then backend;
   keep `ALLOW_LEGACY_UNAUTH_SYNC=1` only until the school web token fix ships.

## Remaining / residual
- Desktop legacy HWID keys still verify offline against the legacy salt in
  the desktop app; server-side validation is DB-backed. Migrate customers to
  Ed25519 v2 keys, then retire legacy issuance.
- Whole-DB sync stores remain (now authenticated + stripped); table-wise
  delta sync is a later refactor.
- OTP rate limiting and all limiters are per-instance in-memory; fine for a
  single Railway instance.
- `users` table passwords are bcrypt (already); tenant admin secrets are
  scrypt with legacy-SHA256 rehash-on-login (already present, kept).

## Round 8 (2026-12-19, from Round-7 live retest)

### 1. Email OTP diagnostics
Root cause of "Email OTP delivery is unavailable": that exact message fires
only when RESEND_API_KEY is unset (validateResendConfig). Resend rejections
(unverified domain, bad key) previously returned a different generic 502
with no server-side reason. Now (`src/otpMail.js`):
- Boot log states whether Resend is configured; RESEND_FROM format validated.
- Every send logs Resend HTTP status + error name/message (never the API key
  or the OTP). Client messages stay generic (anti-enumeration unchanged).
- `GET /api/health` reports `emailOtp: configured|not_configured` (no secrets).

Owner Resend setup (Railway env):
1. resend.com -> Domains -> Add `mbasofthub.com`; add the DNS records Resend
   shows (SPF/DKIM TXT) in Cloudflare; wait until status = Verified.
2. API Keys -> Create (Sending access) -> set `RESEND_API_KEY` in Railway.
3. Set `RESEND_FROM=MBA SoftHub <noreply@mbasofthub.com>` (sender domain MUST
   be the verified domain, otherwise Resend returns 403 and OTP fails).
4. Redeploy; confirm `GET /api/health` shows `"emailOtp":"configured"` and
   Railway logs show `[otp] Resend configured`.

### 2. Signup IP-block state (machine-readable)
`POST /api/saas/demo-request` now returns:
- `status`: `trial_active` | `ip_trial_claimed` | `pending_approval`
- `portalReady`: true only when the trial was actually granted
- `approvalRequired`: true when not granted
- `existingTrial`: `{ slug, domain, url, expiresAt, daysRemaining }` when blocked
- NO `recoveryKey`, `licenseKey`, `tenantToken` or `generatedPassword` for
  non-activated tenants (`recoveryKeyStatus: 'pending_activation'` instead;
  the key hash is stored and a usable key is issued at activation/password reset)
`POST /api/saas/start-trial` IP-blocked 403s carry the same
`status/approvalRequired/existingTrial` fields.
Landing page (main_mbasofthub, not in git) MUST render off `status`/
`portalReady` — show "approval needed / trial already claimed on <existingTrial.domain>"
instead of "portal is ready" when `portalReady` is false.

### 3. License key contract
- Trial signup returns the key as `licenseKey` (also stored on the domain).
- `GET /api/saas/status` includes `licenseKey` ONLY for a valid tenant token
  or master (previously leaked to anonymous callers on unactivated domains).
- The Round-7 panel showed no key because that signup was IP-blocked
  (no key is issued until activation — now explicit via `status`).

### 4. Fake-tenant status
Shape confirmed stable + tested: `{ exists:false, status:'not_found',
isLocked:true, ... }`, no license key, no auto-registration.

### 5. Placeholder cleanup
`POST /api/saas/admin/cleanup-placeholders` (master secret header
`x-mba-secret`). Dry-run by default: lists domains that are placeholders by
ALL guards (status unactivated, no license key, no demo request/cloud
account, no school/restaurant sync data, no pharmacy tenant record).
Delete only with `{ "dryRun": false }`. Run dry-run first, review the list
(e.g. the Round-6-era `totally-fake-school-xyz` row), then delete.

Tests: 18 existing + 10 new (test/round8.test.js) pass; boot smoke PASS.
