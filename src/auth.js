// Shared security helpers: JWT secret resolution, rate limiting, tenant
// authorization, credential stripping, SaaS license verification, audit log.
// Pure/injectable where possible so unit tests need no database.
import crypto from 'crypto';
import jwt from 'jsonwebtoken';

// ── JWT secret ──────────────────────────────────────────────────────────────
// Production must provide JWT_SECRET (>= 32 chars). Outside production an
// ephemeral per-process secret is generated so local dev/tests still boot
// (tokens die on restart — acceptable locally, never silently in prod).
export function resolveJwtSecret(env = process.env) {
  const s = String(env.JWT_SECRET || '').trim();
  if (s.length >= 32) return s;
  if (String(env.NODE_ENV || '').toLowerCase() === 'production') {
    throw new Error('JWT_SECRET must be set (>= 32 chars) in production. Generate: openssl rand -hex 32');
  }
  console.warn('⚠️ JWT_SECRET missing/short — using ephemeral dev secret. Set JWT_SECRET (>=32 chars) in production.');
  return crypto.randomBytes(32).toString('hex');
}

export function timingSafeEqualStr(a, b) {
  const ba = Buffer.from(String(a ?? ''));
  const bb = Buffer.from(String(b ?? ''));
  if (ba.length !== bb.length || ba.length === 0) return false;
  return crypto.timingSafeEqual(ba, bb);
}

// ── Rate limiter (in-memory sliding window) ─────────────────────────────────
export function createRateLimiter({ windowMs = 15 * 60 * 1000, max = 10, keyFn } = {}) {
  const hits = new Map();
  const defaultKey = (req) => {
    const ip = String(req.headers?.['cf-connecting-ip'] || req.headers?.['x-forwarded-for'] || req.ip || 'unknown').split(',')[0].trim();
    return ip;
  };
  function check(key, now = Date.now()) {
    const arr = (hits.get(key) || []).filter((t) => now - t < windowMs);
    if (arr.length >= max) {
      hits.set(key, arr);
      return { allowed: false, retryAfterMs: windowMs - (now - arr[0]) };
    }
    arr.push(now);
    hits.set(key, arr);
    return { allowed: true };
  }
  function middleware(req, res, next) {
    const key = (keyFn ? keyFn(req) : defaultKey(req)) || 'unknown';
    const r = check(String(key));
    if (!r.allowed) {
      res.setHeader('Retry-After', String(Math.ceil(r.retryAfterMs / 1000)));
      return res.status(429).json({ ok: false, error: 'Too many attempts. Please try again later.' });
    }
    return next();
  }
  return { middleware, check, _hits: hits };
}

// ── Tenant secret hashing (scrypt, domain-bound) ────────────────────────────
export function hashTenantSecret(domain, secret) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(`${String(domain || '').toLowerCase()}:${secret}`, salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

export function verifyTenantSecret(domain, candidate, storedHash) {
  if (!storedHash || !candidate) return { ok: false, legacy: false };
  const s = String(storedHash);
  if (s.startsWith('scrypt$')) {
    const parts = s.split('$');
    if (parts.length !== 3) return { ok: false, legacy: false };
    const [, salt, hex] = parts;
    const derived = crypto.scryptSync(`${String(domain || '').toLowerCase()}:${candidate}`, salt, 64);
    const expected = Buffer.from(hex, 'hex');
    if (derived.length !== expected.length) return { ok: false, legacy: false };
    return { ok: crypto.timingSafeEqual(derived, expected), legacy: false };
  }
  const domLow = String(domain || '').toLowerCase();
  const shaRaw = crypto.createHash('sha256').update(`${domain}:${candidate}`).digest('hex');
  const shaLow = crypto.createHash('sha256').update(`${domLow}:${candidate}`).digest('hex');
  const ok = shaRaw === s || shaLow === s;
  return { ok, legacy: ok };
}

// ── Credential stripping for sync payloads ──────────────────────────────────
// Plaintext credential fields must never be stored in or returned from the
// sync stores. Hashed variants (passwordHash, pinHash, *_hash) are kept:
// offline clients verify logins against them locally.
const CREDENTIAL_KEYS = new Set([
  'password', 'passwd', 'pwd', 'pin', 'loginpin', 'loginpassword',
  'financialpin', 'wifipassword', 'recoverykey', 'secretkey', 'apikey',
]);
export function stripCredentials(value) {
  if (Array.isArray(value)) return value.map(stripCredentials);
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (CREDENTIAL_KEYS.has(k.toLowerCase())) continue;
      out[k] = stripCredentials(v);
    }
    return out;
  }
  return value;
}

// ── SaaS license keys ───────────────────────────────────────────────────────
// New keys are signed with MBA_SAAS_SALT from env. The legacy salt shipped in
// source (public repo) is forgeable, so legacy-salt signatures are accepted
// ONLY when the presented key exactly matches the license_key stored for the
// domain (keys actually issued before rotation). Magic renewal keys removed.
export const LEGACY_SAAS_SALT = 'MBA_SEC_2026_SAAS_CLOUD_9874';

export function saasSalt(env = process.env) {
  return String(env.MBA_SAAS_SALT || '').trim();
}

function cyrb53Pair(raw) {
  let h1 = 0xdeadbeef ^ raw.length;
  let h2 = 0x41c6ce57 ^ raw.length;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return [h1, h2];
}

export function computeDomainHash8(domain, normalizeTenant) {
  const d = normalizeTenant(domain);
  const [h1, h2] = cyrb53Pair(d);
  const val = (h1 ^ h2) >>> 0;
  return val.toString(16).toUpperCase().padStart(8, '0');
}

export function computeSaasSignature(productCode, expHex, limitsHex, domainHash8, salt) {
  const raw = `${String(productCode).toUpperCase()}|${String(expHex).toUpperCase()}|${String(limitsHex).toUpperCase()}|${String(domainHash8).toUpperCase()}|${salt}`;
  const [h1, h2] = cyrb53Pair(raw);
  const combined = 4294967296 * (2097151 & h2) + (h1 >>> 0);
  return (combined % 0xffffff).toString(16).toUpperCase().padStart(6, '0');
}

export function buildSaasLicenseKey({ productCode, expiresAt, maxBranches = 10, maxCounters = 5, domain, normalizeTenant, env = process.env }) {
  const salt = saasSalt(env) || LEGACY_SAAS_SALT;
  const expEpoch = Math.floor(new Date(expiresAt).getTime() / 86400000);
  const expHex = (expEpoch & 0xffff).toString(16).toUpperCase().padStart(4, '0');
  const limitsHex = ((((maxBranches & 0xff) << 8) | (maxCounters & 0xff)) & 0xffff).toString(16).toUpperCase().padStart(4, '0');
  const domainHash8 = computeDomainHash8(domain, normalizeTenant);
  const sig = computeSaasSignature(productCode, expHex, limitsHex, domainHash8, salt);
  return `MBA-SAAS-${String(productCode).toUpperCase()}-${expHex}-${limitsHex}-${domainHash8}-${sig}`;
}

const ALLOWED_PRODUCTS = new Set(['PHM', 'PHARMIGO', 'SCH', 'MAD', 'SCHOOL', 'RES', 'HOS', 'HOT', 'RESTAURANT', 'HOSPITALITY', 'SHP', 'SHOPIGO', 'RICE', 'HUMRAZ', 'GHAR', 'GHAR_KHARCHA', 'CHK', 'GAR', 'GRO', 'RET', 'SRV', 'BAG', 'PAI', 'ALL']);

// Portal host per product — bare slug ("javedmirza") ko poora tenant
// domain banana. 2026-12-29 defect: admin ne slug likha, backend ne usi
// ko domain save kar diya, Portal URL "https://javedmirza" ban gaya.
export const SAAS_PORTAL_HOSTS = {
  PHM: 'pharmigo.mbasofthub.com', PHARMIGO: 'pharmigo.mbasofthub.com',
  SCH: 'school.mbasofthub.com', MAD: 'school.mbasofthub.com', SCHOOL: 'school.mbasofthub.com',
  RES: 'restaurant.mbasofthub.com', RESTAURANT: 'restaurant.mbasofthub.com',
  SHP: 'shopigo.mbasofthub.com', SHOPIGO: 'shopigo.mbasofthub.com',
  RICE: 'humraz.mbasofthub.com', HUMRAZ: 'humraz.mbasofthub.com',
  GHAR: 'ghar.mbasofthub.com', GHAR_KHARCHA: 'ghar.mbasofthub.com',
};
export function expandSaasDomain(raw, productCode = 'PHM') {
  let clean = String(raw || '').trim().toLowerCase()
    .replace(/^https?:\/\//, '').split('/')[0].split('?')[0].split(':')[0].trim();
  if (!clean) return '';
  if (clean.includes('.')) return clean;
  const host = SAAS_PORTAL_HOSTS[String(productCode || 'PHM').toUpperCase()] || SAAS_PORTAL_HOSTS.PHM;
  return `${clean}.${host}`;
}

export function isProductCodeCompatible(keyProductCode, expectedProduct) {
  const k = String(keyProductCode || '').toUpperCase();
  const e = String(expectedProduct || '').toUpperCase();
  if (!e || k === 'ALL') return true;
  const groups = [
    new Set(['SCH', 'MAD', 'SCHOOL']),
    new Set(['PHM', 'PHARMIGO']),
    new Set(['HOS', 'HOT', 'RES', 'RESTAURANT', 'HOSPITALITY']),
    new Set(['SHP', 'SHOPIGO']),
    new Set(['RICE', 'HUMRAZ']),
    new Set(['GHAR', 'GHAR_KHARCHA']),
  ];
  for (const g of groups) if (g.has(e)) return g.has(k);
  return k === e;
}

// storedLicenseKey: license_key currently on the saas_domains row (or '').
export function verifySaasLicenseKey(keyInput, domain, expectedProduct = '', { storedLicenseKey = '', normalizeTenant, env = process.env } = {}) {
  const cleanKey = String(keyInput || '').trim().toUpperCase();
  const stored = String(storedLicenseKey || '').trim().toUpperCase();
  const isStoredKey = stored !== '' && timingSafeEqualStr(cleanKey, stored);
  const parts = cleanKey.split('-');

  if (parts.length === 7 && parts[0] === 'MBA' && parts[1] === 'SAAS') {
    const [, , productCode, expHex, limitsHex, keyDomainHash, keySig] = parts;
    if (!ALLOWED_PRODUCTS.has(productCode)) return { valid: false, message: `Unsupported Product Code: ${productCode}` };
    if (!isProductCodeCompatible(productCode, expectedProduct)) {
      return { valid: false, message: `Product Mismatch: Key is for ${productCode}, not ${expectedProduct}` };
    }
    const expectedHash = computeDomainHash8(domain, normalizeTenant);
    if (keyDomainHash !== expectedHash && keyDomainHash !== 'ANYCLOUD') {
      return { valid: false, message: 'Domain Mismatch: Key is bound to another portal domain.' };
    }
    const envSalt = saasSalt(env);
    const sigOkEnv = envSalt !== '' && keySig === computeSaasSignature(productCode, expHex, limitsHex, keyDomainHash, envSalt);
    const sigOkLegacy = keySig === computeSaasSignature(productCode, expHex, limitsHex, keyDomainHash, LEGACY_SAAS_SALT);
    if (!sigOkEnv && !(sigOkLegacy && isStoredKey)) {
      return { valid: false, message: 'Invalid SaaS Cryptographic Signature' };
    }
    let expiresAt; let isLifetime = false;
    if (expHex === 'FFFF') {
      isLifetime = true;
      expiresAt = new Date('2099-12-31T23:59:59Z');
    } else {
      expiresAt = new Date(parseInt(expHex, 16) * 86400 * 1000);
      if (expiresAt.getTime() < Date.now()) {
        return { valid: false, message: `SaaS License Key Expired on ${expiresAt.toISOString().split('T')[0]}` };
      }
    }
    const limits = parseInt(limitsHex, 16) || 0x3214;
    const maxBranches = Math.max(1, (limits >> 8) & 0xff);
    const maxCounters = Math.max(1, limits & 0xff);
    const planTier = maxBranches > 1 ? 'partner_enterprise' : (maxCounters > 1 ? 'single_shop_cloud' : 'starter');
    return { valid: true, expiresAt, isLifetime, maxBranches, maxCounters, planTier, productCode: productCode === 'ALL' ? (expectedProduct || 'PHM') : productCode, cleanKey };
  }

  // Legacy PHARM- checksum format is trivially forgeable: accept only the
  // exact key stored for this domain (keys issued before this change).
  if (parts.length === 5 && parts[0] === 'PHARM') {
    if (!isStoredKey) return { valid: false, message: 'Legacy key not recognized for this portal.' };
    const expEpoch = parseInt(parts[1], 16);
    const expiresAt = new Date(expEpoch * 86400 * 1000);
    if (expiresAt.getTime() < Date.now()) return { valid: false, message: 'Key Expired' };
    const bc = parseInt(parts[3], 16) ^ 0x3c9a;
    return {
      valid: true, expiresAt, isLifetime: false,
      maxBranches: Math.max(1, (bc >> 8) & 0xff), maxCounters: Math.max(1, bc & 0xff),
      planTier: 'professional', cleanKey,
    };
  }

  if (parts.length === 6 && parts[0] === 'MBA') {
    return { valid: false, message: 'Desktop PC Hardware-Locked key cannot be used on Cloud SaaS Portal. Use MBA-SAAS-... Cloud Key.' };
  }
  return { valid: false, message: 'Invalid SaaS Key Format. Expected MBA-SAAS-<PRODUCT>-...' };
}

// ── Tenant authorization middleware ─────────────────────────────────────────
// Accepted credentials:
//  1. Tenant-session JWT (purpose=tenant_session, domain claim) — issued by
//     /api/saas/verify-tenant-login and demo signup.
//  2. User JWT from /api/auth/login (numeric tenant_id) — for CRUD APIs.
//  3. Super-admin JWT (role=mba_super_admin) — any tenant.
//  4. The tenant's stored license key as Bearer (Restaurant client presents
//     its license key; constant-time compared against saas_domains row).
// Tenant always comes from the credential; a conflicting ?tenant= is 403.
// ALLOW_LEGACY_UNAUTH_SYNC=1 opens a logged grace path for old clients that
// send no credential yet (rollout only — turn off after web deploys).
export function extractBearer(req) {
  const h = String(req.headers?.authorization || '');
  if (h.startsWith('Bearer ')) return h.slice(7).trim();
  const x = String(req.headers?.['x-tenant-token'] || '').trim();
  if (x) return x;
  if (req.method === 'GET' && req.query?.token) return String(req.query.token).trim();
  return '';
}

export function createTenantAuth({ query, jwtSecret, normalizeTenant, allowLegacy = false, audit = null }) {
  async function resolveAuth(req, requestedDomain) {
    const token = extractBearer(req);
    if (!token) return { ok: false, status: 401, error: 'Unauthorized: session token required' };
    try {
      const dec = jwt.verify(token, jwtSecret);
      if (dec?.role === 'mba_super_admin') return { ok: true, auth: { kind: 'master', domain: requestedDomain } };
      if (dec?.purpose === 'tenant_session' && dec.domain) {
        const dom = normalizeTenant(dec.domain);
        if (requestedDomain && dom !== requestedDomain) {
          // Shared portal roots (e.g. school.mbasofthub.com) host many tenant
          // subdomains; a token for a subdomain of the requested root is the
          // tenant's own credential, not a cross-tenant access.
          const SHARED_ROOTS = new Set([
            'pharmigo.mbasofthub.com', 'pharma.mbasofthub.com',
            'restaurant.mbasofthub.com', 'shopigo.mbasofthub.com',
            'instisedu.mbasofthub.com', 'school.mbasofthub.com',
            'humraz.mbasofthub.com',
          ]);
          if (!(SHARED_ROOTS.has(requestedDomain) && dom.endsWith(`.${requestedDomain}`))) {
            return { ok: false, status: 403, error: 'Forbidden: token belongs to another tenant' };
          }
        }
        return { ok: true, auth: { kind: 'tenant', domain: dom, user: dec.user || 'admin', role: dec.role || 'admin' } };
      }
      if (dec && (dec.id !== undefined) && dec.tenant_id !== undefined) {
        return { ok: true, auth: { kind: 'user', userId: dec.id, tenantNumericId: dec.tenant_id, role: dec.role, domain: requestedDomain } };
      }
      return { ok: false, status: 401, error: 'Unauthorized: invalid token' };
    } catch {
      // Not a JWT — try stored license key for the requested domain.
      if (requestedDomain && query) {
        try {
          const r = await query(`SELECT license_key FROM saas_domains WHERE domain = $1 LIMIT 1`, [requestedDomain]);
          const stored = r.rows?.[0]?.license_key || '';
          if (stored && timingSafeEqualStr(token.toUpperCase(), String(stored).toUpperCase())) {
            return { ok: true, auth: { kind: 'license', domain: requestedDomain } };
          }
        } catch { /* fall through */ }
      }
      return { ok: false, status: 401, error: 'Unauthorized: invalid or expired token' };
    }
  }

  // getRequestedDomain(req) -> normalized domain the client asked for.
  function requireTenantDomain(getRequestedDomain) {
    return async (req, res, next) => {
      try {
        const requested = normalizeTenant(getRequestedDomain(req));
        const r = await resolveAuth(req, requested);
        if (!r.ok) {
          if (allowLegacy && r.status === 401) {
            req.auth = { kind: 'legacy', domain: requested };
            req.tenantDomain = requested;
            res.setHeader('X-Auth-Warning', 'legacy-unauthenticated-sync');
            if (audit) audit(req, 'legacy_unauth_sync', requested, { path: req.path }).catch(() => {});
            return next();
          }
          return res.status(r.status).json({ ok: false, error: r.error });
        }
        if (r.auth.kind === 'user' && requested) {
          // Numeric user tokens carry no domain; bind via tenants.slug when possible.
          if (query) {
            const t = await query(`SELECT slug FROM tenants WHERE id = $1 LIMIT 1`, [r.auth.tenantNumericId]).catch(() => ({ rows: [] }));
            const slug = String(t.rows?.[0]?.slug || '').toLowerCase();
            if (slug && slug.includes('.') && slug !== requested) {
              return res.status(403).json({ ok: false, error: 'Forbidden: token belongs to another tenant' });
            }
          }
        }
        req.auth = r.auth;
        req.tenantDomain = r.auth.domain || requested;
        return next();
      } catch (err) {
        return res.status(500).json({ ok: false, error: 'Authorization check failed' });
      }
    };
  }

  function requireUser(req, res, next) {
    const token = extractBearer(req);
    if (!token) return res.status(401).json({ ok: false, error: 'Unauthorized: token required' });
    try {
      const dec = jwt.verify(token, jwtSecret);
      if (dec?.role === 'mba_super_admin') { req.auth = { kind: 'master' }; req.user = dec; return next(); }
      if (dec && dec.id !== undefined && dec.tenant_id !== undefined) {
        req.auth = { kind: 'user', userId: dec.id, tenantNumericId: dec.tenant_id, role: dec.role };
        req.user = dec;
        return next();
      }
      return res.status(401).json({ ok: false, error: 'Unauthorized: invalid token' });
    } catch {
      return res.status(401).json({ ok: false, error: 'Unauthorized: invalid or expired token' });
    }
  }

  return { requireTenantDomain, requireUser, resolveAuth };
}

// ── Tenant token refresh ────────────────────────────────────────────────────
// Clients (Restaurant/Shopigo/Pharmigo web) obtain a tenant_session JWT at
// owner login (/api/saas/verify-tenant-login). That token expires (30d), and
// PIN-only devices never re-run the password login, so sync died with 401
// forever. This exchange lets a client trade a still-valid tenant token OR
// the tenant's stored license key (both already accepted by resolveAuth)
// for a fresh tenant token — no password needed. An expired JWT alone is
// NOT enough: resolveAuth rejects it, so a stolen expired token stays dead
// unless the caller also holds the license key or logs in again.
export async function refreshTenantToken(req, requestedDomain, { resolveAuth, signToken }) {
  const domain = String(requestedDomain || '').trim().toLowerCase();
  if (!domain) return { ok: false, status: 400, error: 'Tenant domain required' };
  const r = await resolveAuth(req, domain);
  if (!r.ok) return { ok: false, status: r.status || 401, error: r.error || 'Unauthorized' };
  if (r.auth.kind === 'user') {
    return { ok: false, status: 403, error: 'Forbidden: user token cannot mint tenant token' };
  }
  const authDomain = r.auth.domain || domain;
  const tenantToken = signToken({
    purpose: 'tenant_session',
    domain: authDomain,
    tenant: authDomain,
    user: r.auth.user || 'admin',
    role: r.auth.role || 'admin',
  });
  return { ok: true, status: 200, tenantToken, domain: authDomain, via: r.auth.kind };
}

// ── Audit log ───────────────────────────────────────────────────────────────
export async function auditLog(query, req, eventType, domain, details = {}) {
  try {
    const ip = String(req?.headers?.['cf-connecting-ip'] || req?.headers?.['x-forwarded-for'] || req?.ip || '').split(',')[0].trim().slice(0, 64);
    await query(
      `INSERT INTO mba_activity_logs (product_code, event_type, domain, ip_address, country, details) VALUES ($1,$2,$3,$4,$5,$6::jsonb)`,
      ['SAAS', String(eventType).slice(0, 48), String(domain || '').slice(0, 120), ip, 'PK', JSON.stringify(details || {})]
    );
  } catch { /* audit must never break the request */ }
}

// ── Signup slug decision (pure, unit-tested) ────────────────────────────────
// Round-6 bug: a status auto-registration created the domain row first, then
// signup saw a "different" client_name and minted a second -xxxx slug.
// Reuse the slug when the existing row is an auto-registered placeholder or
// the same owner (phone) already claimed it; suffix only on real collision.
export function decideSlugAction({ existingDomain, existingRequest, phone, defaultClientName }) {
  if (existingRequest && phone && String(existingRequest.phone || '') === String(phone)) {
    return { action: 'reuse_existing_request' };
  }
  if (!existingDomain) return { action: 'create' };
  const status = String(existingDomain.status || '');
  const name = String(existingDomain.client_name || '').toLowerCase();
  const isPlaceholder = status === 'unactivated' && name === String(defaultClientName || '').toLowerCase();
  if (isPlaceholder) return { action: 'reuse_placeholder' };
  if (status === 'unactivated' && !existingRequest) return { action: 'reuse_placeholder' };
  return { action: 'suffix_collision' };
}

// ── Pharmigo portal-host alias (pharma -> pharmigo migration) ──────────────
// New Pharmigo tenants mint under pharmigo.mbasofthub.com; tenants created
// before the migration live under <slug>.pharma.mbasofthub.com. The two
// bases are aliases for the SAME tenant slug: signup lookups, IP-trial
// same-shop checks and status resolution must match across both, or a
// returning legacy customer would be minted a duplicate tenant/trial.
// Non-Pharmigo domains have no alias (exact match only).
export const PHM_PORTAL_BASES = ['pharmigo.mbasofthub.com', 'pharma.mbasofthub.com'];

export function normalizeTenantDomainLoose(raw) {
  return String(raw || '').trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0].split(':')[0].trim();
}

export function tenantDomainSlug(domain) {
  return normalizeTenantDomainLoose(domain).split('.')[0] || '';
}

export function phmEquivalentDomains(domain) {
  const d = normalizeTenantDomainLoose(domain);
  const slug = tenantDomainSlug(d);
  const base = d.slice(slug.length + 1);
  if (!slug || !PHM_PORTAL_BASES.includes(base)) return d ? [d] : [];
  return PHM_PORTAL_BASES.map((b) => `${slug}.${b}`);
}

export function isEquivalentTenantDomain(a, b) {
  const da = normalizeTenantDomainLoose(a);
  const db = normalizeTenantDomainLoose(b);
  if (!da || !db) return false;
  if (da === db) return true;
  return phmEquivalentDomains(da).includes(db);
}

export function hashOtp(domain, email, otp) {
  return crypto.createHash('sha256').update(`${String(domain).toLowerCase()}:${String(email).toLowerCase()}:${otp}`).digest('hex');
}
