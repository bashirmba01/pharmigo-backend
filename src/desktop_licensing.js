import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import jwt from 'jsonwebtoken';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const TRIAL_HOURS = 72; // Strict 3-day free trial (server UTC)
const DEFAULT_DESKTOP_CREDITS = 100000;
const DESKTOP_FEATURES_ALL = [
  'all', 'transcribe', 'translate', 'voice_dub', 'recap',
  'voice_clone', 'thumbnail', 'watermark', 'smart_fit', 'export',
];

function b64uEncode(buf) {
  return Buffer.from(buf).toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function resolveCountryFromReq(req) {
  return String(
    req.headers['cf-ipcountry']
    || req.headers['x-vercel-ip-country']
    || req.body?.country
    || 'PK'
  ).trim().toUpperCase().slice(0, 8);
}

function resolveIpFromReq(req) {
  const fwd = String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || req.ip || '').split(',')[0].trim();
  return fwd.slice(0, 64) || '0.0.0.0';
}

export function loadOrCreateEd25519KeyPair(keyDir) {
  if (process.env.MBA_ED25519_PRIVATE_KEY_PEM && process.env.MBA_ED25519_PUBLIC_KEY_PEM) {
    return {
      privateKeyPem: process.env.MBA_ED25519_PRIVATE_KEY_PEM.replace(/\\n/g, '\n'),
      publicKeyPem: process.env.MBA_ED25519_PUBLIC_KEY_PEM.replace(/\\n/g, '\n'),
    };
  }
  const dir = keyDir || path.resolve(__dirname, '..', 'data');
  fs.mkdirSync(dir, { recursive: true });
  const privPath = path.join(dir, 'ed25519_private.pem');
  const pubPath = path.join(dir, 'ed25519_public.pem');

  if (fs.existsSync(privPath) && fs.existsSync(pubPath)) {
    return {
      privateKeyPem: fs.readFileSync(privPath, 'utf8'),
      publicKeyPem: fs.readFileSync(pubPath, 'utf8'),
    };
  }
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  fs.writeFileSync(privPath, privateKey, { mode: 0o600 });
  fs.writeFileSync(pubPath, publicKey, { mode: 0o644 });
  return { privateKeyPem: privateKey, publicKeyPem: publicKey };
}

export function signLicenseCertificate(payloadObj, privateKeyPem) {
  const payloadBytes = Buffer.from(JSON.stringify(payloadObj), 'utf8');
  const sig = crypto.sign(null, payloadBytes, privateKeyPem);
  return `${b64uEncode(payloadBytes)}.${b64uEncode(sig)}`;
}

export function generateFormattedLicenseKey(productCode = 'BADUB') {
  const tagMap = {
    BADUB: 'DUB',
    BACLIP: 'CLIP',
    PHM: 'PHM',
    SCH: 'SCH',
    RES: 'RES',
    SHP: 'SHP',
    RICE: 'RICE',
    HUMRAZ: 'RICE',
  };
  const norm = String(productCode || 'BADUB').toUpperCase();
  const tag = tagMap[norm] || norm.slice(0, 4);
  const seg = () => crypto.randomBytes(2).toString('hex').toUpperCase();
  return `MBASH-${tag}-${seg()}-${seg()}-${seg()}-${seg()}`;
}

// Legacy / Hybrid MBA-<PROD>-<EXPHEX>-<LIMITS>-<HWID8>-<SIG> algorithms (D:\school ERP & Desktop Suite)
const LEGACY_MASTER_SALT = String(process.env.MBA_LEGACY_SALT || 'MBA_SEC_2026_MASTER_SALT_9874'); // legacy offline keys; server validation is DB-backed
const LEGACY_REVOKE_SALT = String(process.env.MBA_LEGACY_REVOKE_SALT || 'MBA_SEC_2026_MASTER_SALT_9874_REVOKE');

export function normalizeHwid8(rawHwid) {
  return String(rawHwid || '').trim().replace(/[^A-Za-z0-9]/g, '').slice(-8).toUpperCase();
}

const PRODUCT_FILTER_GROUPS = {
  SCH: new Set(['SCH', 'MAD', 'SCHOOL']),
  MAD: new Set(['SCH', 'MAD', 'SCHOOL']),
  SCHOOL: new Set(['SCH', 'MAD', 'SCHOOL']),
  PHM: new Set(['PHM', 'PHARMIGO']),
  PHARMIGO: new Set(['PHM', 'PHARMIGO']),
  RES: new Set(['RES', 'HOS', 'HOT', 'RESTAURANT', 'HOSPITALITY']),
  HOS: new Set(['RES', 'HOS', 'HOT', 'RESTAURANT', 'HOSPITALITY']),
  HOT: new Set(['RES', 'HOS', 'HOT', 'RESTAURANT', 'HOSPITALITY']),
  SHP: new Set(['SHP', 'SHOPIGO']),
  SHOPIGO: new Set(['SHP', 'SHOPIGO']),
  RICE: new Set(['RICE', 'HUMRAZ']),
  HUMRAZ: new Set(['RICE', 'HUMRAZ']),
};

function matchesProductFilter(rowProduct, filterProduct) {
  const f = String(filterProduct || 'ALL').trim().toUpperCase();
  if (!f || f === 'ALL') return true;
  const r = String(rowProduct || '').trim().toUpperCase();
  if (r === f || r === 'ALL') return true;
  const group = PRODUCT_FILTER_GROUPS[f];
  return group ? group.has(r) : false;
}

function computeSaasDomainHash8(domain) {
  const d = String(domain || '').trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0].split(':')[0].trim() || 'pharmigo.mbasofthub.com';
  let h1 = 0xdeadbeef ^ d.length;
  let h2 = 0x41c6ce57 ^ d.length;
  for (let i = 0; i < d.length; i += 1) {
    const ch = d.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return ((h1 ^ h2) >>> 0).toString(16).toUpperCase().padStart(8, '0');
}

export function computeLegacyLicenseSignature(productCode, expHex, limitsHex, hwidHex) {
  const raw = `${String(productCode).toUpperCase()}|${String(expHex).toUpperCase()}|${String(limitsHex).toUpperCase()}|${String(hwidHex).toUpperCase()}|${LEGACY_MASTER_SALT}`;
  let h1 = 0xdeadbeef ^ raw.length;
  let h2 = 0x41c6ce57 ^ raw.length;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  const combined = 4294967296 * (2097151 & h2) + (h1 >>> 0);
  return (combined % 0xffffff).toString(16).toUpperCase().padStart(6, '0');
}

export function computeLegacyRevokeSignature(productCode, hwidHex) {
  const raw = `${String(productCode).toUpperCase()}|${String(hwidHex).toUpperCase()}|${LEGACY_REVOKE_SALT}`;
  let h1 = 0xdeadbeef ^ raw.length;
  let h2 = 0x41c6ce57 ^ raw.length;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  const combined = 4294967296 * (2097151 & h2) + (h1 >>> 0);
  return (combined % 0xffffff).toString(16).toUpperCase().padStart(6, '0');
}

export async function initDesktopLicensingSchema(query) {
  await query(`
    CREATE TABLE IF NOT EXISTS mba_desktop_machines (
      id serial PRIMARY KEY,
      product_code text NOT NULL DEFAULT 'BADUB',
      hwid_hash text NOT NULL,
      pc_name text DEFAULT '',
      os_info text DEFAULT '',
      app_version text DEFAULT '1.0.0',
      ip_address text DEFAULT '',
      country text DEFAULT 'PK',
      status text NOT NULL DEFAULT 'trial',
      trial_started_at timestamptz,
      trial_expires_at timestamptz,
      trial_used bool NOT NULL DEFAULT false,
      license_key text,
      license_activated_at timestamptz,
      credits_limit bigint NOT NULL DEFAULT 100000,
      credits_used bigint NOT NULL DEFAULT 0,
      credits_updated_at timestamptz,
      customer_name text DEFAULT '',
      customer_contact text DEFAULT '',
      first_seen_at timestamptz DEFAULT now(),
      last_seen_at timestamptz DEFAULT now(),
      last_heartbeat_at timestamptz DEFAULT now(),
      UNIQUE(product_code, hwid_hash)
    )
  `);
  await query(`ALTER TABLE mba_desktop_machines ADD COLUMN IF NOT EXISTS license_activated_at timestamptz`).catch(() => {});
  await query(`ALTER TABLE mba_desktop_machines ADD COLUMN IF NOT EXISTS credits_limit bigint NOT NULL DEFAULT 100000`).catch(() => {});
  await query(`ALTER TABLE mba_desktop_machines ADD COLUMN IF NOT EXISTS credits_used bigint NOT NULL DEFAULT 0`).catch(() => {});
  await query(`ALTER TABLE mba_desktop_machines ADD COLUMN IF NOT EXISTS credits_updated_at timestamptz`).catch(() => {});

  await query(`
    CREATE TABLE IF NOT EXISTS mba_service_settings (
      key text PRIMARY KEY,
      value jsonb NOT NULL DEFAULT '{}'::jsonb,
      updated_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS mba_desktop_licenses (
      id serial PRIMARY KEY,
      license_key text UNIQUE NOT NULL,
      product_code text NOT NULL DEFAULT 'BADUB',
      customer_name text NOT NULL DEFAULT 'Customer',
      customer_contact text DEFAULT '',
      customer_email text DEFAULT '',
      plan_name text DEFAULT 'Pro Annual',
      max_pcs int NOT NULL DEFAULT 1,
      bound_hwids jsonb NOT NULL DEFAULT '[]'::jsonb,
      status text NOT NULL DEFAULT 'active',
      expires_at timestamptz,
      notes text DEFAULT '',
      created_at timestamptz DEFAULT now(),
      updated_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS mba_payments (
      id serial PRIMARY KEY,
      product_code text NOT NULL DEFAULT 'BADUB',
      customer_name text NOT NULL DEFAULT 'Customer',
      customer_contact text DEFAULT '',
      license_key text DEFAULT '',
      hwid_hash text DEFAULT '',
      amount_usd numeric NOT NULL DEFAULT 0,
      amount_pkr numeric NOT NULL DEFAULT 0,
      payment_method text NOT NULL DEFAULT 'JazzCash',
      status text NOT NULL DEFAULT 'paid',
      notes text DEFAULT '',
      paid_at timestamptz DEFAULT now(),
      created_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS mba_activity_logs (
      id serial PRIMARY KEY,
      product_code text NOT NULL DEFAULT 'BADUB',
      event_type text NOT NULL,
      hwid_hash text DEFAULT '',
      domain text DEFAULT '',
      pc_name text DEFAULT '',
      ip_address text DEFAULT '',
      country text DEFAULT 'PK',
      details jsonb NOT NULL DEFAULT '{}'::jsonb,
      created_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS mba_app_releases (
      id serial PRIMARY KEY,
      product_code text UNIQUE NOT NULL,
      version text NOT NULL DEFAULT '3.0.0',
      download_url text NOT NULL DEFAULT '',
      release_notes text DEFAULT '',
      sha256 text DEFAULT '',
      is_mandatory boolean NOT NULL DEFAULT false,
      published_at timestamptz DEFAULT now(),
      updated_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS mba_legacy_hwid_keys (
      id serial PRIMARY KEY,
      license_key text UNIQUE NOT NULL,
      product_code text NOT NULL DEFAULT 'PHM',
      hwid_short text NOT NULL,
      raw_hwid text DEFAULT '',
      customer_name text NOT NULL DEFAULT 'Valued Client',
      customer_contact text DEFAULT '',
      branches int NOT NULL DEFAULT 1,
      counters int NOT NULL DEFAULT 2,
      expires_at timestamptz,
      expiry_label text DEFAULT '1 Year',
      status text NOT NULL DEFAULT 'active',
      revoke_key text DEFAULT '',
      amount_usd numeric NOT NULL DEFAULT 0,
      amount_pkr numeric NOT NULL DEFAULT 0,
      payment_method text DEFAULT 'JazzCash',
      notes text DEFAULT '',
      created_at timestamptz DEFAULT now(),
      updated_at timestamptz DEFAULT now(),
      UNIQUE(product_code, hwid_short)
    )
  `);
}

function compareSemver(a, b) {
  const pa = String(a || '0').replace(/^v/i, '').split('.').map((n) => parseInt(n, 10) || 0);
  const pb = String(b || '0').replace(/^v/i, '').split('.').map((n) => parseInt(n, 10) || 0);
  const len = Math.max(pa.length, pb.length, 3);
  for (let i = 0; i < len; i += 1) {
    const va = pa[i] || 0;
    const vb = pb[i] || 0;
    if (va > vb) return 1;
    if (va < vb) return -1;
  }
  return 0;
}

export function mountDesktopAndAdminRoutes(app, deps) {
  const desktopHits = new Map();
  function desktopRateLimit(req, res, next) {
    const ip = String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || req.ip || 'unknown').split(',')[0].trim();
    const nowMs = Date.now();
    const recent = (desktopHits.get(ip) || []).filter((t) => nowMs - t < 15 * 60 * 1000);
    if (recent.length >= 20) return res.status(429).json({ ok: false, error: 'Too many attempts. Please try again later.' });
    recent.push(nowMs);
    desktopHits.set(ip, recent);
    return next();
  }
  const { query, keyDir, jwtSecret } = deps;
  const { privateKeyPem, publicKeyPem } = loadOrCreateEd25519KeyPair(keyDir);
  const resolvedJwtSecret = jwtSecret || process.env.JWT_SECRET || crypto.createHash('sha256').update(privateKeyPem).digest('hex');

  function resolveExpectedAdminSecret() {
    return String(process.env.MBA_ADMIN_SECRET || process.env.OWNER_MASTER_PIN || '').trim();
  }

  function requireAdmin(req, res, next) {
    const authHeader = String(req.headers['authorization'] || '');
    if (authHeader.startsWith('Bearer ')) {
      try {
        const decoded = jwt.verify(authHeader.slice(7).trim(), resolvedJwtSecret);
        if (decoded && decoded.role === 'mba_super_admin') {
          req.admin = decoded;
          return next();
        }
      } catch {
        return res.status(401).json({ ok: false, error: 'Invalid or expired admin token' });
      }
    }
    const secretHeader = String(req.headers['x-mba-admin-secret'] || '').trim();
    const expectedSecret = resolveExpectedAdminSecret();
    const _a = Buffer.from(secretHeader); const _b = Buffer.from(expectedSecret);
    if (expectedSecret && _a.length === _b.length && _a.length > 0 && crypto.timingSafeEqual(_a, _b)) {
      req.admin = { role: 'mba_super_admin', via: 'header_secret' };
      return next();
    }
    return res.status(401).json({ ok: false, error: 'Admin authentication required' });
  }

  async function logActivity({ product = 'BADUB', eventType, hwid = '', domain = '', pcName = '', req = null, details = {} }) {
    try {
      const ip = req ? resolveIpFromReq(req) : '';
      const country = req ? resolveCountryFromReq(req) : 'PK';
      await query(
        `INSERT INTO mba_activity_logs (product_code, event_type, hwid_hash, domain, pc_name, ip_address, country, details)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)`,
        [String(product || 'BADUB').toUpperCase(), eventType, hwid, domain, pcName, ip, country, JSON.stringify(details || {})]
      );
    } catch {
      // telemetry logging must never crash primary response
    }
  }

  async function resolvePendingUpdate(productCode, clientVer) {
    try {
      const r = await query(
        `SELECT * FROM mba_app_releases WHERE product_code = $1 LIMIT 1`,
        [String(productCode || 'BADUB').toUpperCase()]
      );
      if (!r.rows.length) return null;
      const rel = r.rows[0];
      const dl = String(rel.download_url || '').trim();
      if (!dl.startsWith('https://')) return null;
      if (compareSemver(rel.version, clientVer || '0.0.0') > 0) {
        return {
          available: true,
          latest_version: rel.version,
          download_url: dl,
          release_notes: rel.release_notes || '',
          sha256: rel.sha256 || '',
          mandatory: Boolean(rel.is_mandatory),
        };
      }
      return null;
    } catch {
      return null;
    }
  }

  function buildSignedCert({ product, hwid, status, plan, expiresAt, activatedAt = null, licenseKey = '', trialUsed = true, creditsLimit = DEFAULT_DESKTOP_CREDITS, creditsUsed = 0 }) {
    const nowSec = Math.floor(Date.now() / 1000);
    const expDateObj = expiresAt ? new Date(expiresAt) : new Date('2099-12-31T23:59:59Z');
    const expSec = Math.floor(expDateObj.getTime() / 1000);
    const isLifetime = !expiresAt || expDateObj.getUTCFullYear() >= 2090;
    const actDateObj = activatedAt ? new Date(activatedAt) : new Date(nowSec * 1000);
    const actSec = Number.isNaN(actDateObj.getTime()) ? nowSec : Math.floor(actDateObj.getTime() / 1000);
    const remainingSec = isLifetime ? null : Math.max(0, expSec - nowSec);
    const refreshAfter = status === 'trial'
      ? Math.min(expSec, nowSec + 86400)
      : Math.min(expSec, nowSec + 7 * 86400);
    const cLim = Math.max(0, Number(creditsLimit ?? DEFAULT_DESKTOP_CREDITS));
    const cUsd = Math.max(0, Number(creditsUsed ?? 0));
    const cRem = Math.max(0, cLim - cUsd);

    const payload = {
      v: 2,
      issuer: 'MBA SoftHub',
      product: String(product || 'BADUB').toUpperCase(),
      hwid: String(hwid || ''),
      status,
      plan,
      features: DESKTOP_FEATURES_ALL,
      trial_used: Boolean(trialUsed),
      credits_limit: cLim,
      credits_used: cUsd,
      credits_remaining: cRem,
      license_id: licenseKey ? `${licenseKey.slice(0, 12)}***` : '',
      activated_utc: actSec,
      lifetime: isLifetime,
      issued_utc: nowSec,
      server_utc: nowSec,
      refresh_after_utc: refreshAfter,
      expires_utc: expSec,
      nonce: crypto.randomBytes(8).toString('hex'),
    };
    return {
      payload,
      certificate: signLicenseCertificate(payload, privateKeyPem),
      activated_at: new Date(actSec * 1000).toISOString(),
      expires_at: expiresAt ? expDateObj.toISOString() : null,
      remaining_seconds: remainingSec,
      lifetime: isLifetime,
      credits_limit: cLim,
      credits_used: cUsd,
      credits_remaining: cRem,
    };
  }

  async function resolveDefaultCreditsLimit() {
    try {
      const r = await query(`SELECT value FROM mba_service_settings WHERE key = 'synvoice_pool' LIMIT 1`);
      const v = r.rows?.[0]?.value;
      if (v && Number(v.default_credits_limit) >= 0) {
        return Number(v.default_credits_limit);
      }
    } catch { /* ignore */ }
    return DEFAULT_DESKTOP_CREDITS;
  }

  async function evaluateMachineEntitlement(productCode, hwidHash) {
    const mRes = await query(
      `SELECT * FROM mba_desktop_machines WHERE product_code = $1 AND hwid_hash = $2 LIMIT 1`,
      [productCode, hwidHash]
    );
    if (mRes.rows.length === 0) {
      return { allowed: false, code: 'UNREGISTERED', machine: null, license: null, creditsLimit: DEFAULT_DESKTOP_CREDITS, creditsUsed: 0, creditsRemaining: DEFAULT_DESKTOP_CREDITS };
    }
    const machine = mRes.rows[0];
    const creditsLimit = Math.max(0, Number(machine.credits_limit ?? DEFAULT_DESKTOP_CREDITS));
    const creditsUsed = Math.max(0, Number(machine.credits_used ?? 0));
    const creditsRemaining = Math.max(0, creditsLimit - creditsUsed);
    if (machine.status === 'banned') {
      return { allowed: false, code: 'MACHINE_BANNED', message: 'This machine has been suspended by MBA SoftHub.', machine, license: null, creditsLimit, creditsUsed, creditsRemaining };
    }

    // Check paid license if linked
    if (machine.license_key) {
      const lRes = await query(
        `SELECT * FROM mba_desktop_licenses WHERE license_key = $1 LIMIT 1`,
        [machine.license_key]
      );
      if (lRes.rows.length > 0) {
        const lic = lRes.rows[0];
        const actAt = machine.license_activated_at || lic.created_at || machine.first_seen_at || machine.last_seen_at || null;
        const hwids = Array.isArray(lic.bound_hwids) ? lic.bound_hwids : [];
        if (lic.status === 'revoked' || lic.status === 'suspended') {
          return { allowed: false, code: 'LICENSE_REVOKED', message: 'Your license key has been revoked or suspended.', activatedAt: actAt, expiresAt: lic.expires_at, plan: lic.plan_name || 'Pro', machine, license: lic, creditsLimit, creditsUsed, creditsRemaining };
        }
        if (lic.expires_at && new Date(lic.expires_at).getTime() <= Date.now()) {
          return { allowed: false, code: 'LICENSE_EXPIRED', message: 'Your subscription has expired. Please renew on mbasofthub.com.', activatedAt: actAt, expiresAt: lic.expires_at, plan: lic.plan_name || 'Pro', machine, license: lic, creditsLimit, creditsUsed, creditsRemaining };
        }
        if (hwids.length > 0 && !hwids.includes(hwidHash)) {
          return { allowed: false, code: 'HWID_UNBOUND', message: 'This machine was unbound from the license.', activatedAt: actAt, expiresAt: lic.expires_at, plan: lic.plan_name || 'Pro', machine, license: lic, creditsLimit, creditsUsed, creditsRemaining };
        }
        return {
          allowed: true,
          code: 'LICENSE_ACTIVE',
          status: 'active',
          plan: lic.plan_name || 'Pro',
          activatedAt: actAt,
          expiresAt: lic.expires_at,
          licenseKey: lic.license_key,
          machine,
          license: lic,
          creditsLimit,
          creditsUsed,
          creditsRemaining,
        };
      }
    }

    // Check strict 3-day server trial
    if (machine.trial_used && machine.trial_expires_at) {
      const expMs = new Date(machine.trial_expires_at).getTime();
      const trialActAt = machine.trial_started_at || machine.first_seen_at || null;
      if (expMs > Date.now() && machine.status === 'trial') {
        return {
          allowed: true,
          code: 'TRIAL_ACTIVE',
          status: 'trial',
          plan: '3-Day Free Trial',
          activatedAt: trialActAt,
          expiresAt: machine.trial_expires_at,
          machine,
          license: null,
          creditsLimit,
          creditsUsed,
          creditsRemaining,
        };
      }
      await query(
        `UPDATE mba_desktop_machines SET status = 'expired' WHERE id = $1 AND status = 'trial'`,
        [machine.id]
      ).catch(() => {});
      return {
        allowed: false,
        code: 'TRIAL_EXPIRED',
        message: 'Your 3-day free trial on this PC has ended. Enter a license key from mbasofthub.com to continue.',
        activatedAt: trialActAt,
        expiresAt: machine.trial_expires_at,
        plan: '3-Day Free Trial',
        machine,
        license: null,
        creditsLimit,
        creditsUsed,
        creditsRemaining,
      };
    }

    return { allowed: false, code: 'TRIAL_REQUIRED', message: 'Start your 3-day free trial or activate a license key.', machine, license: null, creditsLimit, creditsUsed, creditsRemaining };
  }

  // ------------------------------------------------------------------
  // 1. DESKTOP PUBLIC & ENTITLEMENT ROUTES (/api/v2/desktop/*)
  // ------------------------------------------------------------------
  app.get('/api/v2/desktop/public-key', (_req, res) => {
    res.json({ ok: true, algorithm: 'Ed25519', public_key_pem: publicKeyPem });
  });

  app.get('/api/v2/desktop/latest', async (req, res) => {
    try {
      const product = String(req.query.product || 'BADUB').toUpperCase();
      const r = await query(`SELECT product_code, version, download_url, release_notes, sha256, is_mandatory, published_at FROM mba_app_releases WHERE product_code = $1 LIMIT 1`, [product]);
      const row = r.rows[0] || null;
      return res.json({
        ok: true,
        release: row ? {
          product_code: row.product_code,
          version: row.version,
          download_url: row.download_url,
          release_notes: row.release_notes || '',
          sha256: row.sha256 || '',
          mandatory: Boolean(row.is_mandatory),
          published_at: row.published_at,
        } : null,
      });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });

  app.post('/api/v2/telemetry/download', async (req, res) => {
    const product = String(req.body?.product || 'BADUB').toUpperCase();
    await logActivity({ product, eventType: 'download_click', req, details: { source: req.body?.source || 'website' } });
    res.json({ ok: true });
  });

  app.post('/api/v2/desktop/trial/start', desktopRateLimit, async (req, res) => {
    try {
      const productCode = String(req.body?.product || 'BADUB').toUpperCase();
      const hwidHash = String(req.body?.hwid || '').trim().toUpperCase();
      const pcName = String(req.body?.pc_name || '').trim().slice(0, 120);
      const osInfo = String(req.body?.os_info || '').trim().slice(0, 120);
      const appVer = String(req.body?.app_version || '1.0.0').trim().slice(0, 32);
      const ip = resolveIpFromReq(req);
      const country = resolveCountryFromReq(req);

      if (!hwidHash || hwidHash.length < 16) {
        return res.status(400).json({ ok: false, allowed: false, code: 'INVALID_HWID', message: 'Valid Hardware ID required.' });
      }

      const existing = await query(
        `SELECT * FROM mba_desktop_machines WHERE product_code = $1 AND hwid_hash = $2 LIMIT 1`,
        [productCode, hwidHash]
      );

      if (existing.rows.length > 0) {
        await query(
          `UPDATE mba_desktop_machines SET pc_name = COALESCE(NULLIF($3, ''), pc_name), os_info = COALESCE(NULLIF($4, ''), os_info),
           app_version = $5, ip_address = $6, country = $7, last_seen_at = now(), last_heartbeat_at = now()
           WHERE product_code = $1 AND hwid_hash = $2`,
          [productCode, hwidHash, pcName, osInfo, appVer, ip, country]
        );
        const ent = await evaluateMachineEntitlement(productCode, hwidHash);
        if (!ent.allowed) {
          await logActivity({ product: productCode, eventType: 'trial_blocked', hwid: hwidHash, pcName, req, details: { code: ent.code } });
          return res.status(403).json({
            ok: false,
            allowed: false,
            code: ent.code === 'TRIAL_EXPIRED' ? 'TRIAL_ALREADY_USED' : ent.code,
            message: ent.message,
            plan: ent.plan || '3-Day Free Trial',
            activated_at: ent.activatedAt ? new Date(ent.activatedAt).toISOString() : null,
            expires_at: ent.expiresAt ? new Date(ent.expiresAt).toISOString() : null,
            credits_limit: ent.creditsLimit,
            credits_used: ent.creditsUsed,
            credits_remaining: ent.creditsRemaining,
          });
        }
        const cert = buildSignedCert({ product: productCode, hwid: hwidHash, status: ent.status, plan: ent.plan, expiresAt: ent.expiresAt, activatedAt: ent.activatedAt, licenseKey: ent.licenseKey || '', trialUsed: true, creditsLimit: ent.creditsLimit, creditsUsed: ent.creditsUsed });
        const pendingUpdate = await resolvePendingUpdate(productCode, appVer);
        return res.json({ ok: true, allowed: true, code: ent.code, ...cert, server_utc: cert.payload.server_utc, update: pendingUpdate });
      }

      const defaultCreds = await resolveDefaultCreditsLimit();
      const trialStart = new Date();
      const trialExpires = new Date(trialStart.getTime() + TRIAL_HOURS * 3600 * 1000);
      await query(
        `INSERT INTO mba_desktop_machines
          (product_code, hwid_hash, pc_name, os_info, app_version, ip_address, country, status, trial_started_at, trial_expires_at, trial_used, credits_limit, credits_used)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'trial', $8, $9, true, $10, 0)`,
        [productCode, hwidHash, pcName, osInfo, appVer, ip, country, trialStart.toISOString(), trialExpires.toISOString(), defaultCreds]
      );

      await logActivity({ product: productCode, eventType: 'app_opened', hwid: hwidHash, pcName, req });
      await logActivity({ product: productCode, eventType: 'trial_started', hwid: hwidHash, pcName, req, details: { hours: TRIAL_HOURS, credits_limit: defaultCreds } });

      const cert = buildSignedCert({
        product: productCode,
        hwid: hwidHash,
        status: 'trial',
        plan: '3-Day Free Trial',
        activatedAt: trialStart.toISOString(),
        expiresAt: trialExpires.toISOString(),
        trialUsed: true,
        creditsLimit: defaultCreds,
        creditsUsed: 0,
      });
      const pendingUpdate = await resolvePendingUpdate(productCode, appVer);
      return res.json({
        ok: true,
        allowed: true,
        code: 'TRIAL_STARTED',
        message: '3-Day Full-Feature Free Trial activated for this PC.',
        ...cert,
        server_utc: cert.payload.server_utc,
        update: pendingUpdate,
      });
    } catch (err) {
      return res.status(500).json({ ok: false, allowed: false, code: 'SERVER_ERROR', message: err.message });
    }
  });

  app.post('/api/v2/desktop/activate', desktopRateLimit, async (req, res) => {
    try {
      const productCode = String(req.body?.product || 'BADUB').toUpperCase();
      const hwidHash = String(req.body?.hwid || '').trim().toUpperCase();
      const licenseKey = String(req.body?.license_key || '').trim().toUpperCase();
      const pcName = String(req.body?.pc_name || '').trim().slice(0, 120);
      const osInfo = String(req.body?.os_info || '').trim().slice(0, 120);
      const appVer = String(req.body?.app_version || '1.0.0').trim().slice(0, 32);
      const ip = resolveIpFromReq(req);
      const country = resolveCountryFromReq(req);

      if (!hwidHash || hwidHash.length < 16 || !licenseKey) {
        return res.status(400).json({ ok: false, allowed: false, code: 'INVALID_REQUEST', message: 'Hardware ID and License Key are required.' });
      }

      const lRes = await query(`SELECT * FROM mba_desktop_licenses WHERE license_key = $1 LIMIT 1`, [licenseKey]);
      let lic = lRes.rows[0] || null;
      let isLegacyBridge = false;

      if (!lic) {
        // Bridge D:\school Keygen (MBA-*) keys into unified desktop activation seamlessly
        const legRes = await query(`SELECT * FROM mba_legacy_hwid_keys WHERE license_key = $1 LIMIT 1`, [licenseKey]).catch(() => ({ rows: [] }));
        if (legRes.rows.length > 0) {
          const leg = legRes.rows[0];
          const hwid8 = normalizeHwid8(hwidHash);
          if (leg.hwid_short && leg.hwid_short !== 'ANYPC' && leg.hwid_short !== hwid8) {
            return res.status(403).json({
              ok: false,
              allowed: false,
              code: 'HWID_MISMATCH',
              message: `Key is hardware-bound to HWID8 ${leg.hwid_short}, not this PC (${hwid8}).`,
            });
          }
          lic = {
            id: leg.id,
            license_key: leg.license_key,
            product_code: leg.product_code,
            customer_name: leg.customer_name,
            customer_contact: leg.customer_contact,
            plan_name: `${leg.expiry_label || 'Official'} (${leg.branches || 1}B/${leg.counters || 2}C)`,
            max_pcs: leg.counters || 1,
            bound_hwids: [hwidHash],
            status: leg.status,
            expires_at: leg.expires_at,
            created_at: leg.created_at,
          };
          isLegacyBridge = true;
        }
      }

      if (!lic) {
        return res.status(404).json({ ok: false, allowed: false, code: 'INVALID_KEY', message: 'License key not found.' });
      }
      if (!matchesProductFilter(lic.product_code, productCode)) {
        return res.status(403).json({ ok: false, allowed: false, code: 'PRODUCT_MISMATCH', message: `This key is for ${lic.product_code}, not ${productCode}.` });
      }
      if (lic.status !== 'active') {
        return res.status(403).json({ ok: false, allowed: false, code: 'LICENSE_REVOKED', message: `License status is ${lic.status}.` });
      }
      if (lic.expires_at && new Date(lic.expires_at).getTime() <= Date.now()) {
        return res.status(403).json({ ok: false, allowed: false, code: 'LICENSE_EXPIRED', message: 'License key has expired.' });
      }

      if (!isLegacyBridge) {
        const hwids = Array.isArray(lic.bound_hwids) ? [...lic.bound_hwids] : [];
        if (!hwids.includes(hwidHash)) {
          if (hwids.length >= (lic.max_pcs || 1)) {
            await logActivity({ product: productCode, eventType: 'license_hwid_mismatch', hwid: hwidHash, pcName, req, details: { license_key: licenseKey } });
            return res.status(403).json({
              ok: false,
              allowed: false,
              code: 'HWID_LIMIT_REACHED',
              message: `License is already bound to ${hwids.length}/${lic.max_pcs || 1} PC(s). Contact MBA SoftHub to transfer device.`,
            });
          }
          hwids.push(hwidHash);
          await query(
            `UPDATE mba_desktop_licenses SET bound_hwids = $1::jsonb, updated_at = now() WHERE id = $2`,
            [JSON.stringify(hwids), lic.id]
          );
        }
      }

      const defaultCredsAct = await resolveDefaultCreditsLimit();
      const mUpd = await query(
        `INSERT INTO mba_desktop_machines
          (product_code, hwid_hash, pc_name, os_info, app_version, ip_address, country, status, trial_used, license_key, license_activated_at, credits_limit, credits_used, customer_name, customer_contact, last_seen_at, last_heartbeat_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', true, $8, now(), $9, 0, $10, $11, now(), now())
         ON CONFLICT (product_code, hwid_hash) DO UPDATE SET
           pc_name = COALESCE(NULLIF($3, ''), mba_desktop_machines.pc_name),
           os_info = COALESCE(NULLIF($4, ''), mba_desktop_machines.os_info),
           app_version = $5,
           ip_address = $6,
           country = $7,
           status = 'active',
           trial_used = true,
           license_key = $8,
           license_activated_at = COALESCE(
             CASE WHEN mba_desktop_machines.license_key = $8 THEN mba_desktop_machines.license_activated_at END,
             now()
           ),
           customer_name = COALESCE(NULLIF($10, ''), mba_desktop_machines.customer_name),
           customer_contact = COALESCE(NULLIF($11, ''), mba_desktop_machines.customer_contact),
           last_seen_at = now(),
           last_heartbeat_at = now()
         RETURNING license_activated_at, credits_limit, credits_used`,
        [productCode, hwidHash, pcName, osInfo, appVer, ip, country, licenseKey, defaultCredsAct, lic.customer_name || '', lic.customer_contact || '']
      );

      const actRow = mUpd?.rows?.[0] || {};
      const actAt = actRow.license_activated_at || lic.created_at || new Date().toISOString();
      const actCredLim = Number(actRow.credits_limit ?? defaultCredsAct);
      const actCredUsd = Number(actRow.credits_used ?? 0);
      await logActivity({ product: productCode, eventType: 'license_activated', hwid: hwidHash, pcName, req, details: { plan: lic.plan_name } });
      const cert = buildSignedCert({
        product: productCode,
        hwid: hwidHash,
        status: 'active',
        plan: lic.plan_name || 'Pro',
        activatedAt: actAt,
        expiresAt: lic.expires_at,
        licenseKey,
        trialUsed: true,
        creditsLimit: actCredLim,
        creditsUsed: actCredUsd,
      });
      const pendingUpdate = await resolvePendingUpdate(productCode, appVer);
      return res.json({
        ok: true,
        allowed: true,
        code: 'LICENSE_ACTIVE',
        message: `Activated ${lic.plan_name} on this hardware PC.`,
        ...cert,
        server_utc: cert.payload.server_utc,
        update: pendingUpdate,
      });
    } catch (err) {
      return res.status(500).json({ ok: false, allowed: false, code: 'SERVER_ERROR', message: err.message });
    }
  });

  app.post(['/api/v2/desktop/status', '/api/v2/desktop/heartbeat'], async (req, res) => {
    try {
      const productCode = String(req.body?.product || 'BADUB').toUpperCase();
      const hwidHash = String(req.body?.hwid || '').trim().toUpperCase();
      const appVer = String(req.body?.app_version || '1.0.0').trim().slice(0, 32);
      const pcName = String(req.body?.pc_name || '').trim().slice(0, 120);
      const ip = resolveIpFromReq(req);
      const country = resolveCountryFromReq(req);

      if (!hwidHash || hwidHash.length < 16) {
        return res.status(400).json({ ok: false, allowed: false, code: 'INVALID_HWID', message: 'Valid Hardware ID required.' });
      }

      await query(
        `UPDATE mba_desktop_machines SET app_version = $3, pc_name = COALESCE(NULLIF($4, ''), pc_name),
         ip_address = $5, country = $6, last_seen_at = now(), last_heartbeat_at = now()
         WHERE product_code = $1 AND hwid_hash = $2`,
        [productCode, hwidHash, appVer, pcName, ip, country]
      ).catch(() => {});

      const ent = await evaluateMachineEntitlement(productCode, hwidHash);
      if (!ent.allowed) {
        return res.status(403).json({
          ok: false,
          allowed: false,
          code: ent.code,
          message: ent.message || 'License verification required.',
          plan: ent.plan || null,
          activated_at: ent.activatedAt ? new Date(ent.activatedAt).toISOString() : null,
          expires_at: ent.expiresAt ? new Date(ent.expiresAt).toISOString() : null,
          credits_limit: ent.creditsLimit,
          credits_used: ent.creditsUsed,
          credits_remaining: ent.creditsRemaining,
          server_utc: Math.floor(Date.now() / 1000),
        });
      }

      const cert = buildSignedCert({
        product: productCode,
        hwid: hwidHash,
        status: ent.status,
        plan: ent.plan,
        activatedAt: ent.activatedAt,
        expiresAt: ent.expiresAt,
        licenseKey: ent.licenseKey || '',
        trialUsed: true,
        creditsLimit: ent.creditsLimit,
        creditsUsed: ent.creditsUsed,
      });
      const pendingUpdate = await resolvePendingUpdate(productCode, appVer);
      return res.json({ ok: true, allowed: true, code: ent.code, ...cert, server_utc: cert.payload.server_utc, update: pendingUpdate });
    } catch (err) {
      return res.status(500).json({ ok: false, allowed: false, code: 'SERVER_ERROR', message: err.message });
    }
  });

  // ------------------------------------------------------------------
  // 2. ADMIN AUTH & LIVE SAAS DASHBOARD APIS (/api/v2/admin/*)
  // ------------------------------------------------------------------
  const adminLoginAttempts = new Map();
  app.post('/api/v2/admin/login', (req, res) => {
    const ipKey = String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || req.ip || 'unknown').split(',')[0].trim();
    const nowMs = Date.now();
    const recent = (adminLoginAttempts.get(ipKey) || []).filter((t) => nowMs - t < 15 * 60 * 1000);
    if (recent.length >= 10) {
      return res.status(429).json({ ok: false, error: 'Too many attempts. Please try again later.' });
    }
    const secret = String(req.body?.secret || '').trim();
    const expected = resolveExpectedAdminSecret();
    if (!expected) {
      return res.status(503).json({ ok: false, error: 'MBA_ADMIN_SECRET is not configured on backend server.' });
    }
    const a = Buffer.from(secret); const b = Buffer.from(expected);
    const match = a.length === b.length && a.length > 0 && crypto.timingSafeEqual(a, b);
    if (!match) {
      recent.push(nowMs);
      adminLoginAttempts.set(ipKey, recent);
      return res.status(401).json({ ok: false, error: 'Invalid Master Admin credentials.' });
    }
    adminLoginAttempts.delete(ipKey);
    const token = jwt.sign({ role: 'mba_super_admin' }, resolvedJwtSecret, { expiresIn: '24h' });
    return res.json({ ok: true, token, brand: 'MBA SoftHub' });
  });

  app.get('/api/v2/admin/dashboard/overview', requireAdmin, async (req, res) => {
    try {
      const product = String(req.query.product || 'ALL').toUpperCase();
      const days = Math.min(365, Math.max(1, parseInt(String(req.query.days || '30'), 10) || 30));
      const prodFilter = product === 'ALL' ? null : product;

      const [machAll, licAll, saasAll, legAll, payAll, actAll, ipTrialAll] = await Promise.all([
        query(`SELECT * FROM mba_desktop_machines`),
        query(`SELECT * FROM mba_desktop_licenses ORDER BY created_at DESC`),
        query(`SELECT * FROM saas_domains ORDER BY updated_at DESC`).catch(() => ({ rows: [] })),
        query(`SELECT * FROM mba_legacy_hwid_keys`).catch(() => ({ rows: [] })),
        query(`SELECT * FROM mba_payments WHERE status = 'paid' ORDER BY paid_at DESC`),
        query(`SELECT * FROM mba_activity_logs ORDER BY created_at DESC LIMIT 80`),
        query(`SELECT * FROM saas_ip_trials ORDER BY last_seen_at DESC`).catch(() => ({ rows: [] })),
      ]);

      const machRes = { rows: machAll.rows.filter((r) => matchesProductFilter(r.product_code, product)) };
      const licRes = { rows: licAll.rows.filter((r) => matchesProductFilter(r.product_code, product)) };
      const saasRes = { rows: saasAll.rows.filter((r) => matchesProductFilter(r.product_code, product)) };
      const ipTrialRes = { rows: ipTrialAll.rows.filter((r) => matchesProductFilter(r.product_code, product)) };
      const legRes = { rows: legAll.rows.filter((r) => matchesProductFilter(r.product_code, product)) };
      const payRes = { rows: payAll.rows.filter((r) => matchesProductFilter(r.product_code, product)) };
      const actRes = { rows: actAll.rows.filter((r) => matchesProductFilter(r.product_code, product)).slice(0, 40) };

      const nowMs = Date.now();
      const fifteenMinAgo = nowMs - 15 * 60 * 1000;
      const monthStart = new Date();
      monthStart.setUTCDate(1);
      monthStart.setUTCHours(0, 0, 0, 0);

      const machines = machRes.rows;
      const licenses = licRes.rows;
      const saasRows = saasRes.rows;
      const ipTrials = ipTrialRes.rows;

      const activeDesktopLicenses = licenses.filter(
        (l) => l.status === 'active' && (!l.expires_at || new Date(l.expires_at).getTime() > nowMs)
      ).length;
      const activeSaas = saasRows.filter(
        (s) => s.status === 'active' && (!s.expires_at || new Date(s.expires_at).getTime() > nowMs)
      ).length;
      const trialsRunningDesktop = machines.filter(
        (m) => m.status === 'trial' && m.trial_expires_at && new Date(m.trial_expires_at).getTime() > nowMs
      ).length;
      const trialsRunningSaas = saasRows.filter(
        (s) => s.status === 'trial' && s.expires_at && new Date(s.expires_at).getTime() > nowMs
      ).length;
      const trialsRunningIp = ipTrials.filter(
        (t) => t.status === 'trial' && t.expires_at && new Date(t.expires_at).getTime() > nowMs
      ).length;
      const trialsOnlineIp = ipTrials.filter(
        (t) => t.last_seen_at && new Date(t.last_seen_at).getTime() >= fifteenMinAgo && t.expires_at && new Date(t.expires_at).getTime() > nowMs
      ).length;
      const trialsExpiredIp = ipTrials.filter(
        (t) => t.status === 'expired' || (t.status === 'trial' && t.expires_at && new Date(t.expires_at).getTime() <= nowMs)
      ).length;
      const trialsConvertedIp = ipTrials.filter((t) => t.status === 'converted').length;
      const locationCounts = new Map();
      for (const t of ipTrials) {
        if (t.status === 'trial' && t.expires_at && new Date(t.expires_at).getTime() > nowMs) {
          const loc = [t.city, t.country || 'PK'].filter(Boolean).join(', ') || 'Unknown';
          locationCounts.set(loc, (locationCounts.get(loc) || 0) + 1);
        }
      }
      const activeTrialLocations = [...locationCounts.entries()]
        .sort((a, b) => b[1] - a[1])
        .slice(0, 12)
        .map(([location, count]) => ({ location, count }));

      const onlineDesktop = machines.filter(
        (m) => m.last_heartbeat_at && new Date(m.last_heartbeat_at).getTime() >= fifteenMinAgo
      ).length;
      const onlineSaas = saasRows.filter(
        (s) => s.last_seen_at && new Date(s.last_seen_at).getTime() >= fifteenMinAgo
      ).length;
      const onlineNow = onlineDesktop + Math.max(onlineSaas, trialsOnlineIp);

      const becamePaid = machines.filter((m) => m.status === 'active' && m.license_key).length;
      const endedNotPaid = machines.filter(
        (m) => m.trial_used && !m.license_key && m.trial_expires_at && new Date(m.trial_expires_at).getTime() <= nowMs
      ).length;
      const convDenom = becamePaid + endedNotPaid;
      const conversionPct = convDenom > 0 ? Math.round((becamePaid / convDenom) * 100) : 0;

      let revMonthUsd = 0;
      let revAllUsd = 0;
      const seriesMap = new Map();
      for (const p of payRes.rows) {
        const amt = Number(p.amount_usd || 0);
        revAllUsd += amt;
        const pMs = new Date(p.paid_at || p.created_at).getTime();
        if (pMs >= monthStart.getTime()) revMonthUsd += amt;
        if (pMs >= nowMs - days * 86400 * 1000) {
          const dayKey = new Date(pMs).toISOString().slice(0, 10);
          seriesMap.set(dayKey, (seriesMap.get(dayKey) || 0) + amt);
        }
      }

      const revenueSeries = [];
      for (let i = days - 1; i >= 0; i--) {
        const dKey = new Date(nowMs - i * 86400 * 1000).toISOString().slice(0, 10);
        revenueSeries.push({ date: dKey, amount_usd: Number((seriesMap.get(dKey) || 0).toFixed(2)) });
      }

      const sevenDaysMs = nowMs + 7 * 86400 * 1000;
      const expiringSoon = licenses
        .filter((l) => l.status === 'active' && l.expires_at && new Date(l.expires_at).getTime() > nowMs && new Date(l.expires_at).getTime() <= sevenDaysMs)
        .slice(0, 15);

      const pendingSaasRows = saasRows.filter(
        (s) => s.status === 'unactivated' || (!s.status && !s.expires_at)
      );
      const activeLegacyKeys = (legRes.rows || []).filter((l) => l.status === 'active').length;

      const enrichedIpTrials = ipTrials.map((t) => {
        const seenMs = t.last_seen_at ? new Date(t.last_seen_at).getTime() : 0;
        const expMs = t.expires_at ? new Date(t.expires_at).getTime() : 0;
        const daysRemaining = expMs ? Math.ceil((expMs - nowMs) / (1000 * 86400)) : 0;
        const effectiveStatus = t.status === 'revoked' ? 'revoked' : (t.status === 'converted' ? 'converted' : (daysRemaining >= 0 ? 'trial' : 'expired'));
        return {
          ...t,
          online: seenMs >= fifteenMinAgo,
          days_remaining: daysRemaining,
          effective_status: effectiveStatus,
          location: [t.city, t.region, t.country].filter(Boolean).join(', ') || t.country || 'Unknown',
        };
      });

      const dubMachines = machines.filter((m) => String(m.product_code || '').toUpperCase() === 'BADUB');
      const totalCreditsUsed = dubMachines.reduce((acc, m) => acc + Math.max(0, Number(m.credits_used || 0)), 0);
      const totalCreditsLimit = dubMachines.reduce((acc, m) => acc + Math.max(0, Number(m.credits_limit ?? DEFAULT_DESKTOP_CREDITS)), 0);
      const exhaustedPcs = dubMachines.filter((m) => Number(m.credits_used || 0) >= Number(m.credits_limit ?? DEFAULT_DESKTOP_CREDITS)).length;

      return res.json({
        ok: true,
        kpis: {
          active_licenses: activeDesktopLicenses + activeSaas + activeLegacyKeys,
          revenue_this_month_usd: Number(revMonthUsd.toFixed(2)),
          revenue_all_time_usd: Number(revAllUsd.toFixed(2)),
          trials_running: trialsRunningDesktop + trialsRunningSaas + trialsRunningIp,
          trials_running_web_ip: trialsRunningIp,
          trials_total_web_ip: ipTrials.length,
          trials_online_web_ip: trialsOnlineIp,
          trials_expired_web_ip: trialsExpiredIp,
          trials_converted_web_ip: trialsConvertedIp,
          total_pcs: machines.length,
          total_saas_portals: saasRows.length,
          active_saas_portals: activeSaas,
          pending_saas_approvals: pendingSaasRows.length,
          legacy_keys_total: (legRes.rows || []).length,
          online_now: onlineNow,
          online_desktop: onlineDesktop,
          online_saas: onlineSaas,
          total_credits_used: totalCreditsUsed,
          total_credits_limit: totalCreditsLimit,
          exhausted_pcs: exhaustedPcs,
        },
        web_trial_summary: {
          total: ipTrials.length,
          active: trialsRunningIp,
          online_now: trialsOnlineIp,
          expired: trialsExpiredIp,
          converted: trialsConvertedIp,
          locations: activeTrialLocations,
        },
        ip_trials: enrichedIpTrials.slice(0, 100),
        pending_saas_list: pendingSaasRows.slice(0, 12),
        trial_conversion: {
          became_paid: becamePaid + trialsConvertedIp,
          trial_ended_not_paid: endedNotPaid + trialsExpiredIp,
          conversion_pct: (becamePaid + trialsConvertedIp + endedNotPaid + trialsExpiredIp) > 0
            ? Math.round(((becamePaid + trialsConvertedIp) / (becamePaid + trialsConvertedIp + endedNotPaid + trialsExpiredIp)) * 100)
            : conversionPct,
        },
        revenue_series: revenueSeries,
        expiring_soon: expiringSoon,
        live_activity: actRes.rows,
      });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });

  app.get('/api/v2/admin/dashboard/payments', requireAdmin, async (req, res) => {
    try {
      const product = String(req.query.product || 'ALL').toUpperCase();
      const days = Math.min(365, Math.max(1, parseInt(String(req.query.days || '30'), 10) || 30));
      const prodFilter = product === 'ALL' ? null : product;
      const nowMs = Date.now();
      const cutoff = new Date(nowMs - days * 86400 * 1000).toISOString();

      const [payAll, actAll, machAll] = await Promise.all([
        query(`SELECT * FROM mba_payments WHERE paid_at >= $1 ORDER BY paid_at DESC`, [cutoff]),
        query(`SELECT event_type, product_code FROM mba_activity_logs`),
        query(`SELECT * FROM mba_desktop_machines`),
      ]);
      const payRes = { rows: payAll.rows.filter((r) => matchesProductFilter(r.product_code, product)) };
      const actFiltered = actAll.rows.filter((r) => matchesProductFilter(r.product_code, product));
      const evMap = {};
      for (const a of actFiltered) {
        evMap[a.event_type] = (evMap[a.event_type] || 0) + 1;
      }
      const machRes = { rows: machAll.rows.filter((r) => matchesProductFilter(r.product_code, product)) };
      const machines = machRes.rows;
      const paidMachines = machines.filter((m) => m.status === 'active' && m.license_key).length;
      const endedTrials = machines.filter((m) => m.trial_used && m.trial_expires_at && new Date(m.trial_expires_at).getTime() <= nowMs).length;

      let totalUsd = 0;
      const byMethod = {};
      for (const p of payRes.rows) {
        if (p.status !== 'paid') continue;
        const amt = Number(p.amount_usd || 0);
        totalUsd += amt;
        const meth = p.payment_method || 'Other';
        byMethod[meth] = (byMethod[meth] || 0) + amt;
      }

      return res.json({
        ok: true,
        summary: {
          revenue_usd: Number(totalUsd.toFixed(2)),
          licenses_sold: payRes.rows.filter((p) => p.status === 'paid').length,
          new_pcs: machines.length,
          trial_to_paid_pct: (paidMachines + endedTrials) > 0 ? Math.round((paidMachines / Math.max(1, machines.length)) * 100) : 0,
          avg_per_day_usd: Number((totalUsd / days).toFixed(2)),
        },
        funnel: {
          website_downloads: evMap.download_click || machines.length,
          opened_app: machines.length,
          trial_started: machines.filter((m) => m.trial_used).length,
          trial_ended: endedTrials,
          paid: paidMachines || payRes.rows.length,
        },
        payment_methods: Object.entries(byMethod).map(([method, amount_usd]) => ({ method, amount_usd: Number(amount_usd.toFixed(2)) })),
        payments: payRes.rows,
      });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });

  app.get('/api/v2/admin/machines', requireAdmin, async (req, res) => {
    try {
      const product = String(req.query.product || 'ALL').toUpperCase();
      const search = String(req.query.q || '').trim().toLowerCase();
      const [mRes, lRes, sRes] = await Promise.all([
        query(`SELECT * FROM mba_desktop_machines ORDER BY last_seen_at DESC`),
        query(`SELECT * FROM mba_desktop_licenses ORDER BY created_at DESC`),
        query(`SELECT * FROM saas_domains ORDER BY updated_at DESC`).catch(() => ({ rows: [] })),
      ]);

      const filterFn = (row) => {
        if (!search) return true;
        return JSON.stringify(row).toLowerCase().includes(search);
      };

      const licByKey = new Map((lRes.rows || []).map((l) => [l.license_key, l]));
      const fifteenMinAgo = Date.now() - 15 * 60 * 1000;
      const enrichedMachines = (mRes.rows || [])
        .filter((m) => matchesProductFilter(m.product_code, product))
        .map((m) => {
          const linkedLic = m.license_key ? licByKey.get(m.license_key) : null;
          const hbMs = m.last_heartbeat_at ? new Date(m.last_heartbeat_at).getTime() : 0;
          const usesCredits = String(m.product_code || '').toUpperCase() === 'BADUB';
          const cLimit = usesCredits ? Math.max(0, Number(m.credits_limit ?? DEFAULT_DESKTOP_CREDITS)) : 0;
          const cUsed = usesCredits ? Math.max(0, Number(m.credits_used ?? 0)) : 0;
          const cRem = usesCredits ? Math.max(0, cLimit - cUsed) : 0;
          return {
            ...m,
            online: hbMs >= fifteenMinAgo,
            activated_at: m.license_activated_at || (linkedLic ? linkedLic.created_at : null) || m.trial_started_at || m.first_seen_at || null,
            effective_expires_at: linkedLic ? linkedLic.expires_at : (m.trial_expires_at || null),
            plan_name: linkedLic ? linkedLic.plan_name : (m.trial_used ? '3-Day Free Trial' : ''),
            uses_credits: usesCredits,
            credits_limit: cLimit,
            credits_used: cUsed,
            credits_remaining: cRem,
            credits_pct: usesCredits ? (cLimit > 0 ? Math.min(100, Math.round((cUsed / cLimit) * 100)) : 100) : 0,
          };
        });

      const enrichedSaas = (sRes.rows || [])
        .filter((s) => matchesProductFilter(s.product_code, product))
        .map((s) => {
          const seenMs = s.last_seen_at ? new Date(s.last_seen_at).getTime() : 0;
          return {
            ...s,
            domainHash: computeSaasDomainHash8(s.domain),
            online: seenMs >= fifteenMinAgo,
          };
        });

      res.json({
        ok: true,
        machines: enrichedMachines.filter(filterFn),
        licenses: lRes.rows.filter((l) => matchesProductFilter(l.product_code, product) && filterFn(l)),
        saas_domains: enrichedSaas.filter(filterFn),
      });
    } catch (err) {
      res.status(500).json({ ok: false, error: err.message });
    }
  });

  app.post('/api/v2/admin/licenses/issue', requireAdmin, async (req, res) => {
    try {
      const {
        product_code = 'BADUB',
        customer_name = 'Customer',
        customer_contact = '',
        customer_email = '',
        plan_name = 'Pro Annual',
        duration_days = 365,
        max_pcs = 1,
        bind_hwid = '',
        amount_usd = 0,
        amount_pkr = 0,
        payment_method = 'JazzCash',
        notes = '',
      } = req.body || {};

      const prod = String(product_code || 'BADUB').toUpperCase();
      const key = generateFormattedLicenseKey(prod);
      const isLifetime = Number(duration_days) >= 36000;
      const exp = isLifetime
        ? new Date('2099-12-31T23:59:59Z')
        : new Date(Date.now() + Math.max(1, Number(duration_days) || 30) * 86400 * 1000);
      const hwids = bind_hwid ? [String(bind_hwid).trim().toUpperCase()] : [];

      const ins = await query(
        `INSERT INTO mba_desktop_licenses
          (license_key, product_code, customer_name, customer_contact, customer_email, plan_name, max_pcs, bound_hwids, status, expires_at, notes)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, 'active', $9, $10) RETURNING *`,
        [key, prod, customer_name, customer_contact, customer_email, plan_name, Math.max(1, Number(max_pcs) || 1), JSON.stringify(hwids), exp.toISOString(), notes]
      );

      if (hwids.length > 0) {
        await query(
          `INSERT INTO mba_desktop_machines (product_code, hwid_hash, status, trial_used, license_key, license_activated_at, customer_name, customer_contact)
           VALUES ($1, $2, 'active', true, $3, now(), $4, $5)
           ON CONFLICT (product_code, hwid_hash) DO UPDATE SET
             status = 'active', license_key = $3, license_activated_at = now(), customer_name = COALESCE(NULLIF($4, ''), mba_desktop_machines.customer_name)`,
          [prod, hwids[0], key, customer_name, customer_contact]
        );
      }

      if (Number(amount_usd) > 0 || Number(amount_pkr) > 0) {
        await query(
          `INSERT INTO mba_payments (product_code, customer_name, customer_contact, license_key, hwid_hash, amount_usd, amount_pkr, payment_method, status, notes)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'paid', $9)`,
          [prod, customer_name, customer_contact, key, hwids[0] || '', Number(amount_usd) || 0, Number(amount_pkr) || 0, payment_method, notes]
        );
        await logActivity({ product: prod, eventType: 'payment_recorded', hwid: hwids[0] || '', req, details: { amount_usd, payment_method, license_key: key } });
      }

      await logActivity({ product: prod, eventType: 'admin_issue', hwid: hwids[0] || '', req, details: { license_key: key, plan_name } });
      res.json({ ok: true, license: ins.rows[0] });
    } catch (err) {
      res.status(500).json({ ok: false, error: err.message });
    }
  });

  app.post('/api/v2/admin/machines/action', requireAdmin, async (req, res) => {
    try {
      const { action, product_code = 'BADUB', hwid_hash, license_key, extend_days = 30 } = req.body || {};
      const prod = String(product_code || 'BADUB').toUpperCase();

      if (action === 'ban_machine' && hwid_hash) {
        await query(`UPDATE mba_desktop_machines SET status = 'banned' WHERE product_code = $1 AND hwid_hash = $2`, [prod, hwid_hash.toUpperCase()]);
        await logActivity({ product: prod, eventType: 'admin_revoke', hwid: hwid_hash, req, details: { action } });
        return res.json({ ok: true, message: 'Machine suspended.' });
      }
      if (action === 'unban_machine' && hwid_hash) {
        await query(`UPDATE mba_desktop_machines SET status = 'active' WHERE product_code = $1 AND hwid_hash = $2`, [prod, hwid_hash.toUpperCase()]);
        return res.json({ ok: true, message: 'Machine restored.' });
      }
      if (action === 'revoke_license' && license_key) {
        await query(`UPDATE mba_desktop_licenses SET status = 'revoked', updated_at = now() WHERE license_key = $1`, [license_key]);
        await logActivity({ product: prod, eventType: 'admin_revoke', req, details: { license_key } });
        return res.json({ ok: true, message: 'License revoked globally.' });
      }
      if (action === 'activate_license' && license_key) {
        await query(`UPDATE mba_desktop_licenses SET status = 'active', updated_at = now() WHERE license_key = $1`, [license_key]);
        return res.json({ ok: true, message: 'License restored active.' });
      }
      if (action === 'unbind_hwid' && license_key) {
        await query(`UPDATE mba_desktop_licenses SET bound_hwids = '[]'::jsonb, updated_at = now() WHERE license_key = $1`, [license_key]);
        await query(`UPDATE mba_desktop_machines SET license_key = NULL, status = 'expired' WHERE license_key = $1`, [license_key]);
        return res.json({ ok: true, message: 'Bound PC slot cleared for transfer.' });
      }
      if (action === 'extend_license' && license_key) {
        const addDays = Math.max(1, Number(extend_days) || 30);
        await query(
          `UPDATE mba_desktop_licenses
           SET status = 'active',
               expires_at = GREATEST(COALESCE(expires_at, now()), now()) + ($2 || ' days')::interval,
               updated_at = now()
           WHERE license_key = $1`,
          [license_key, String(addDays)]
        );
        return res.json({ ok: true, message: `Extended license by ${addDays} day(s).` });
      }
      if ((action === 'add_credits' || action === 'set_credits' || action === 'reset_credits') && prod !== 'BADUB') {
        return res.status(400).json({ ok: false, error: `SynVoice credits apply only to BA Dub Studio Pro (BADUB), not ${prod}.` });
      }
      if (action === 'add_credits' && hwid_hash) {
        const addAmt = Math.max(100, Math.min(10000000, parseInt(String(req.body?.amount ?? 50000), 10) || 50000));
        await query(
          `UPDATE mba_desktop_machines
           SET credits_limit = COALESCE(credits_limit, $3) + $4, credits_updated_at = now()
           WHERE product_code = $1 AND hwid_hash = $2`,
          [prod, hwid_hash.toUpperCase(), DEFAULT_DESKTOP_CREDITS, addAmt]
        );
        await logActivity({ product: prod, eventType: 'admin_credits_added', hwid: hwid_hash, req, details: { amount: addAmt } });
        return res.json({ ok: true, message: `Added +${addAmt.toLocaleString()} credits to PC.` });
      }
      if (action === 'set_credits' && hwid_hash) {
        const limAmt = Math.max(0, Math.min(50000000, parseInt(String(req.body?.credits_limit ?? DEFAULT_DESKTOP_CREDITS), 10) || 0));
        const usedAmt = req.body?.credits_used !== undefined ? Math.max(0, parseInt(String(req.body.credits_used), 10) || 0) : null;
        if (usedAmt !== null) {
          await query(
            `UPDATE mba_desktop_machines SET credits_limit = $3, credits_used = $4, credits_updated_at = now() WHERE product_code = $1 AND hwid_hash = $2`,
            [prod, hwid_hash.toUpperCase(), limAmt, usedAmt]
          );
        } else {
          await query(
            `UPDATE mba_desktop_machines SET credits_limit = $3, credits_updated_at = now() WHERE product_code = $1 AND hwid_hash = $2`,
            [prod, hwid_hash.toUpperCase(), limAmt]
          );
        }
        await logActivity({ product: prod, eventType: 'admin_credits_set', hwid: hwid_hash, req, details: { credits_limit: limAmt, credits_used: usedAmt } });
        return res.json({ ok: true, message: `Updated PC credits limit to ${limAmt.toLocaleString()}.` });
      }
      if (action === 'reset_credits' && hwid_hash) {
        await query(
          `UPDATE mba_desktop_machines SET credits_used = 0, credits_updated_at = now() WHERE product_code = $1 AND hwid_hash = $2`,
          [prod, hwid_hash.toUpperCase()]
        );
        await logActivity({ product: prod, eventType: 'admin_credits_reset', hwid: hwid_hash, req });
        return res.json({ ok: true, message: 'Reset PC credits usage to 0.' });
      }
      return res.status(400).json({ ok: false, error: 'Unsupported action or missing identifiers.' });
    } catch (err) {
      res.status(500).json({ ok: false, error: err.message });
    }
  });

  app.get('/api/v2/admin/releases', requireAdmin, async (_req, res) => {
    try {
      const r = await query(`SELECT * FROM mba_app_releases ORDER BY product_code ASC`);
      res.json({ ok: true, releases: r.rows });
    } catch (err) {
      res.status(500).json({ ok: false, error: err.message });
    }
  });

  app.post('/api/v2/admin/releases/publish', requireAdmin, async (req, res) => {
    try {
      const { product_code = 'BADUB', version = '', download_url = '', release_notes = '', sha256 = '', is_mandatory = false } = req.body || {};
      const prod = String(product_code || 'BADUB').trim().toUpperCase();
      const ver = String(version || '').trim().replace(/^v/i, '').slice(0, 32);
      const dl = String(download_url || '').trim();
      if (!ver || !dl.startsWith('https://')) {
        return res.status(400).json({ ok: false, error: 'Valid version (e.g. 3.0.1) and https:// download_url are required.' });
      }
      const r = await query(
        `INSERT INTO mba_app_releases (product_code, version, download_url, release_notes, sha256, is_mandatory, published_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, now(), now())
         ON CONFLICT (product_code) DO UPDATE SET
           version = $2,
           download_url = $3,
           release_notes = $4,
           sha256 = $5,
           is_mandatory = $6,
           published_at = now(),
           updated_at = now()
         RETURNING *`,
        [prod, ver, dl, String(release_notes || ''), String(sha256 || '').trim().toLowerCase(), Boolean(is_mandatory)]
      );
      await logActivity({ product: prod, eventType: 'release_published', req, details: { version: ver, mandatory: Boolean(is_mandatory) } });
      return res.json({ ok: true, release: r.rows[0] });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });

  // ------------------------------------------------------------------
  // 3. D:\SCHOOL ERP/POS HWID KEYGEN SUITE (/api/v2/admin/legacy-keys*)
  // ------------------------------------------------------------------
  function buildLegacyKeyPayload({ productCode, hwid8, durationMonths = 12, customDate = '', branches = 1, counters = 2 }) {
    const prod = String(productCode || 'PHM').trim().toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 6) || 'PHM';
    let expHex = 'FFFF';
    let expDate = new Date('2099-12-31T23:59:59Z');
    let expLabel = 'Lifetime (تاحیات)';

    if (String(durationMonths) === 'custom_date' && customDate) {
      expDate = new Date(`${customDate}T23:59:59Z`);
      if (Number.isNaN(expDate.getTime())) throw new Error('Invalid custom expiry date.');
      expLabel = String(customDate).slice(0, 10);
      const expEpoch = Math.floor(expDate.getTime() / (1000 * 86400));
      expHex = (expEpoch & 0xffff).toString(16).toUpperCase().padStart(4, '0');
    } else if (Number(durationMonths) !== 999) {
      const m = Math.max(1, parseInt(String(durationMonths || 12), 10) || 12);
      expDate = new Date();
      expDate.setMonth(expDate.getMonth() + m);
      expLabel = expDate.toISOString().slice(0, 10);
      const expEpoch = Math.floor(expDate.getTime() / (1000 * 86400));
      expHex = (expEpoch & 0xffff).toString(16).toUpperCase().padStart(4, '0');
    }

    const br = Math.min(250, Math.max(1, parseInt(String(branches || 1), 10) || 1));
    const ct = Math.min(250, Math.max(1, parseInt(String(counters || 2), 10) || 2));
    const limitsHex = (((br & 0xff) << 8) | (ct & 0xff)).toString(16).toUpperCase().padStart(4, '0');
    const sig = computeLegacyLicenseSignature(prod, expHex, limitsHex, hwid8);
    const licenseKey = `MBA-${prod}-${expHex}-${limitsHex}-${hwid8}-${sig}`;
    return { prod, expHex, expDate, expLabel, br, ct, licenseKey };
  }

  app.get('/api/v2/admin/legacy-keys', requireAdmin, async (req, res) => {
    try {
      const product = String(req.query.product || 'ALL').toUpperCase();
      const q = String(req.query.q || '').trim().toLowerCase();
      const r = await query(`SELECT * FROM mba_legacy_hwid_keys ORDER BY updated_at DESC, id DESC`);
      const keys = r.rows.filter((row) => matchesProductFilter(row.product_code, product) && (!q || JSON.stringify(row).toLowerCase().includes(q)));
      return res.json({ ok: true, keys });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });

  app.post('/api/v2/admin/legacy-keys/issue', requireAdmin, async (req, res) => {
    try {
      const {
        product_code = 'PHM',
        hwid = '',
        customer_name = 'Valued Client',
        customer_contact = '',
        duration_months = 12,
        custom_date = '',
        branches = 1,
        counters = 2,
        amount_usd = 0,
        amount_pkr = 0,
        payment_method = 'JazzCash',
        notes = '',
      } = req.body || {};

      const hwid8 = String(hwid || '').trim().toUpperCase() === 'ANYPC' ? 'ANYPC' : normalizeHwid8(hwid);
      if (hwid8 !== 'ANYPC' && hwid8.length < 6) {
        return res.status(400).json({ ok: false, error: 'Valid Hardware ID required (at least 6 alphanumeric characters, or ANYPC).' });
      }

      const { prod, expDate, expLabel, br, ct, licenseKey } = buildLegacyKeyPayload({
        productCode: product_code,
        hwid8,
        durationMonths: duration_months,
        customDate: custom_date,
        branches,
        counters,
      });

      const ins = await query(
        `INSERT INTO mba_legacy_hwid_keys
          (license_key, product_code, hwid_short, raw_hwid, customer_name, customer_contact, branches, counters, expires_at, expiry_label, status, revoke_key, amount_usd, amount_pkr, payment_method, notes, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'active', '', $11, $12, $13, $14, now())
         ON CONFLICT (product_code, hwid_short) DO UPDATE SET
           license_key = $1,
           raw_hwid = COALESCE(NULLIF($4, ''), mba_legacy_hwid_keys.raw_hwid),
           customer_name = COALESCE(NULLIF($5, ''), mba_legacy_hwid_keys.customer_name),
           customer_contact = COALESCE(NULLIF($6, ''), mba_legacy_hwid_keys.customer_contact),
           branches = $7,
           counters = $8,
           expires_at = $9,
           expiry_label = $10,
           status = 'active',
           revoke_key = '',
           amount_usd = $11,
           amount_pkr = $12,
           payment_method = $13,
           notes = COALESCE(NULLIF($14, ''), mba_legacy_hwid_keys.notes),
           updated_at = now()
         RETURNING *`,
        [
          licenseKey, prod, hwid8, String(hwid || '').trim(),
          String(customer_name || 'Valued Client').trim(), String(customer_contact || '').trim(),
          br, ct, expDate.toISOString(), expLabel,
          Number(amount_usd) || 0, Number(amount_pkr) || 0, String(payment_method || 'JazzCash'), String(notes || ''),
        ]
      );

      await query(
        `INSERT INTO licenses (license_key, tier, status, machine_hwid, max_branches, max_devices, expires_at, activated_at)
         VALUES ($1, $2, 'active', $3, $4, $5, $6, now())
         ON CONFLICT (license_key) DO UPDATE SET status = 'active', machine_hwid = $3, expires_at = $6`,
        [licenseKey, prod, hwid8, br, ct, expDate.toISOString()]
      ).catch(() => {});

      if (Number(amount_usd) > 0 || Number(amount_pkr) > 0) {
        await query(
          `INSERT INTO mba_payments (product_code, customer_name, customer_contact, license_key, hwid_hash, amount_usd, amount_pkr, payment_method, status, notes)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'paid', $9)`,
          [prod, String(customer_name || 'Valued Client').trim(), String(customer_contact || ''), licenseKey, hwid8, Number(amount_usd) || 0, Number(amount_pkr) || 0, String(payment_method || 'JazzCash'), String(notes || '')]
        ).catch(() => {});
      }

      await logActivity({ product: prod, eventType: 'legacy_key_issued', hwid: hwid8, req, details: { license_key: licenseKey, expiry_label: expLabel } });
      return res.json({ ok: true, key: ins.rows[0] });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });

  app.post('/api/v2/admin/legacy-keys/action', requireAdmin, async (req, res) => {
    try {
      const { action, id, duration_months = 12 } = req.body || {};
      const existing = await query(`SELECT * FROM mba_legacy_hwid_keys WHERE id = $1 LIMIT 1`, [Number(id)]);
      if (!existing.rows.length) {
        return res.status(404).json({ ok: false, error: 'Key record not found.' });
      }
      const row = existing.rows[0];

      if (action === 'revoke') {
        const revSig = computeLegacyRevokeSignature(row.product_code, row.hwid_short);
        const revokeKey = `MBA-REVOKE-${row.product_code}-${row.hwid_short}-${revSig}`;
        const upd = await query(
          `UPDATE mba_legacy_hwid_keys SET status = 'revoked', revoke_key = $2, updated_at = now() WHERE id = $1 RETURNING *`,
          [row.id, revokeKey]
        );
        await query(`UPDATE licenses SET status = 'revoked' WHERE license_key = $1 OR machine_hwid = $2`, [row.license_key, row.hwid_short]).catch(() => {});
        await logActivity({ product: row.product_code, eventType: 'legacy_key_revoked', hwid: row.hwid_short, req, details: { revoke_key: revokeKey } });
        return res.json({ ok: true, revoke_key: revokeKey, key: upd.rows[0] });
      }

      if (action === 'reactivate') {
        const { expDate, expLabel, licenseKey } = buildLegacyKeyPayload({
          productCode: row.product_code,
          hwid8: row.hwid_short,
          durationMonths: duration_months,
          branches: row.branches || 1,
          counters: row.counters || 2,
        });
        const upd = await query(
          `UPDATE mba_legacy_hwid_keys SET license_key = $2, expires_at = $3, expiry_label = $4, status = 'active', revoke_key = '', updated_at = now() WHERE id = $1 RETURNING *`,
          [row.id, licenseKey, expDate.toISOString(), expLabel]
        );
        await query(
          `INSERT INTO licenses (license_key, tier, status, machine_hwid, max_branches, max_devices, expires_at, activated_at)
           VALUES ($1, $2, 'active', $3, $4, $5, $6, now())
           ON CONFLICT (license_key) DO UPDATE SET status = 'active', expires_at = $6`,
          [licenseKey, row.product_code, row.hwid_short, row.branches || 1, row.counters || 2, expDate.toISOString()]
        ).catch(() => {});
        await logActivity({ product: row.product_code, eventType: 'legacy_key_reactivated', hwid: row.hwid_short, req, details: { license_key: licenseKey } });
        return res.json({ ok: true, key: upd.rows[0] });
      }

      if (action === 'delete') {
        await query(`DELETE FROM mba_legacy_hwid_keys WHERE id = $1`, [row.id]);
        return res.json({ ok: true, deleted: true });
      }

      return res.status(400).json({ ok: false, error: 'Unsupported action.' });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });

  return { requireAdmin, computeSaasDomainHash8, evaluateMachineEntitlement };
}
