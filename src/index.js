import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import os from 'os';
import crypto from 'crypto';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcrypt';
import path from 'path';
import { fileURLToPath } from 'url';
import { query, initSchema, withTransaction, seedRiceTenantDefaults } from './db.js';
import {
  runDailySnapshots, listSnapshots, restoreSnapshot, hasSnapshotsForDate,
  pktDateString, pktHour, SNAPSHOT_STORES,
} from './snapshots.js';
import { mountDesktopAndAdminRoutes } from './desktop_licensing.js';
import { mountSaasAiRoutes } from './saasAiCopilot.js';
import { mountAnalyticsAndDemoRoutes } from './analytics_and_demos.js';
import { mountSynvoiceProxyRoutes } from './synvoice_proxy.js';
import { createDeviceGate, mountDeviceRoutes } from './devices.js';
import { DESKTOP_APP_ORIGINS, cleanHardwareId, checkAndBindLicenseHardware, checkHardwareTrial, recordHardwareTrial, mountHardwareAdminRoutes } from './hardware.js';
import { sendOtpEmail, validateResendConfig, logResendBootStatus } from './otpMail.js';
import {
  resolveJwtSecret, timingSafeEqualStr, createRateLimiter,
  hashTenantSecret, verifyTenantSecret, stripCredentials, expandSaasDomain,
  computeDomainHash8 as computeDomainHash8Auth, computeSaasSignature as computeSaasSignatureAuth,
  buildSaasLicenseKey, verifySaasLicenseKey, saasSalt, LEGACY_SAAS_SALT,
  createTenantAuth, auditLog, hashOtp, refreshTenantToken,
  phmEquivalentDomains, isEquivalentTenantDomain,
} from './auth.js';

const __filename_idx = fileURLToPath(import.meta.url);
const __dirname_idx = path.dirname(__filename_idx);

const app = express();
const PORT = process.env.PORT || 4001;
// Fail closed in production when JWT_SECRET is missing/weak (no hardcoded fallback).
const JWT_SECRET = resolveJwtSecret();
// Rollout grace for pre-Round-7 clients that send no token yet. Default OFF.
const ALLOW_LEGACY_UNAUTH_SYNC = String(process.env.ALLOW_LEGACY_UNAUTH_SYNC || '') === '1';
if (ALLOW_LEGACY_UNAUTH_SYNC) console.warn('⚠️ ALLOW_LEGACY_UNAUTH_SYNC=1 — unauthenticated sync grace is ON. Turn off after web clients send tokens.');
logResendBootStatus();

// Middlewares — CORS restricted to MBA portals + local dev (no reflect-any).
const CORS_EXTRA = String(process.env.CORS_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean);
function corsOriginAllowed(origin) {
  if (!origin) return true; // curl / native apps send no Origin
  // Desktop (Electron) SPA origin — exact match only. Without this the
  // browser blocks every API call from the exe ("Failed to fetch").
  if (DESKTOP_APP_ORIGINS.has(origin)) return true;
  try {
    const u = new URL(origin);
    const host = u.hostname.toLowerCase();
    if (host === 'localhost' || host === '127.0.0.1') return true;
    if (host === 'mbasofthub.com' || host.endsWith('.mbasofthub.com')) return true;
    if (host.endsWith('.pages.dev')) return true;
    return CORS_EXTRA.includes(origin);
  } catch { return false; }
}
app.use(cors({
  origin: (origin, cb) => cb(null, corsOriginAllowed(origin)),
  credentials: true,
}));
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));

// Helper: Hardware ID
function getLocalMachineHwid() {
  try {
    const nets = os.networkInterfaces();
    let mac = '';
    for (const name of Object.keys(nets)) {
      for (const net of nets[name] || []) {
        if (!net.internal && net.mac && net.mac !== '00:00:00:00:00:00') {
          mac = net.mac;
          break;
        }
      }
      if (mac) break;
    }
    const raw = `${os.hostname()}|${mac}`.toUpperCase();
    const cleanHwid = crypto.createHash('sha256').update(raw).digest('hex').substring(0, 8).toUpperCase();
    return { hwid: `PHARM-HWID-${cleanHwid}`, cleanHwid };
  } catch {
    return { hwid: 'PHARM-HWID-F49FBEC7', cleanHwid: 'F49FBEC7' };
  }
}

// In-Memory SSE and LAN Sync storage
const sseClients = new Set();
const syncEventsHistory = [];
const MAX_HISTORY = 1000;
let currentSequence = 0;

// ─────────────────────────────────────────────────────────────
// MULTI-TENANT & SAAS DOMAIN HELPERS
// ─────────────────────────────────────────────────────────────
// License signing salt comes from env (MBA_SAAS_SALT). The legacy salt that
// shipped in source is only honoured for keys already stored on a domain.
// Master secret is env-only; when unset, master endpoints stay locked.
const MBA_MASTER_SECRET = String(process.env.MBA_ADMIN_SECRET || '').trim();

function normalizeTenant(raw) {
  let clean = String(raw || '').trim().toLowerCase();
  clean = clean.replace(/^https?:\/\//, '').split('/')[0].split(':')[0].trim();
  if (!clean || clean === 'default' || clean === 'null' || clean === 'undefined') {
    return 'pharmigo.mbasofthub.com';
  }
  return clean;
}

function getTenantFromReq(req) {
  const raw = req.query?.tenant || req.query?.domain || req.headers['x-tenant-id'] || '';
  return normalizeTenant(raw);
}

function resolveTenantId(req, fallback = 'pharmigo.mbasofthub.com') {
  const raw =
    req?.query?.tenant ||
    req?.query?.tenant_id ||
    req?.query?.domain ||
    req?.headers?.['x-tenant-domain'] ||
    req?.headers?.['x-tenant-id'] ||
    req?.body?.tenant_id ||
    '';
  const clean = String(raw || '').trim().toLowerCase();
  if (!clean || clean === 'default' || clean === 'null' || clean === 'undefined') {
    return normalizeTenant(fallback);
  }
  return normalizeTenant(raw);
}

function computeDomainHash8(domain) { return computeDomainHash8Auth(domain, normalizeTenant); }
function computeSaasSignature(productCode, expHex, limitsHex, domainHash8) {
  return computeSaasSignatureAuth(productCode, expHex, limitsHex, domainHash8, saasSalt() || LEGACY_SAAS_SALT);
}

function defaultClientNameForProduct(domain, productCode = 'PHM') {
  const prefix = (normalizeTenant(domain).split('.')[0] || 'CLIENT').toUpperCase();
  const code = String(productCode || 'PHM').toUpperCase();
  if (code === 'SCH' || code === 'MAD' || code === 'SCHOOL') return `${prefix} Institute`;
  if (code === 'RES' || code === 'HOS' || code === 'HOT' || code === 'RESTAURANT' || code === 'HOSPITALITY') return `${prefix} Hotel & Restaurant`;
  if (code === 'SHP' || code === 'SHOPIGO') return `${prefix} Store`;
  if (code === 'RICE' || code === 'HUMRAZ') return `${prefix} Rice Commission`;
  if (code === 'GHAR' || code === 'GHAR_KHARCHA') return `${prefix} Family`;
  if (code === 'BAG') return `${prefix} BagPrint Unit`;
  if (code === 'CHK') return `${prefix} Flour Mill`;
  if (code === 'PAI') return `${prefix} Paigham Studio`;
  return `${prefix} Pharmacy`;
}

function isProductCodeCompatible(keyProductCode, expectedProduct) {
  const k = String(keyProductCode || '').toUpperCase();
  const e = String(expectedProduct || '').toUpperCase();
  if (!e || k === 'ALL') return true;
  const schoolCodes = new Set(['SCH', 'MAD', 'SCHOOL']);
  const pharmCodes = new Set(['PHM', 'PHARMIGO']);
  const hosCodes = new Set(['HOS', 'HOT', 'RES', 'RESTAURANT', 'HOSPITALITY']);
  const shpCodes = new Set(['SHP', 'SHOPIGO']);
  const riceCodes = new Set(['RICE', 'HUMRAZ']);
  const gharCodes = new Set(['GHAR', 'GHAR_KHARCHA']);
  if (schoolCodes.has(e)) return schoolCodes.has(k);
  if (pharmCodes.has(e)) return pharmCodes.has(k);
  if (hosCodes.has(e)) return hosCodes.has(k);
  if (shpCodes.has(e)) return shpCodes.has(k);
  if (riceCodes.has(e)) return riceCodes.has(k);
  if (gharCodes.has(e)) return gharCodes.has(k);
  return k === e;
}

function verifySaasLicenseKeyServer(keyInput, domain, expectedProduct = '', storedLicenseKey = '') {
  return verifySaasLicenseKey(keyInput, domain, expectedProduct, { storedLicenseKey, normalizeTenant });
}

// ── License key -> shop auto-pehchan (2026-12-28 UX fix) ──────────────────
// Client ko domain yaad rakhna nahi chahiye: admin-issued key saas_domains
// par shop ke sath stored hoti hai, is liye sirf key se shop mil jati hai.
// Key rakhne wala hi shop ka naam/domain dekh sakta hai (key hi saboot hai);
// ghalat/na-mojood key par kuch reveal nahi hota (generic error).
const GENERIC_KEY_FAIL_MSG = 'License key ghalat hai ya abhi tak kisi shop ke liye issue nahi hui — key dobara check karein (MBA-SAAS- se shuru hoti hai). Masla rahe to jis se key mili hai us se rabta karein.';

function rawTenantInput(req) {
  const raw = String(req.body?.domain || req.query?.tenant || req.headers['x-tenant-id'] || '').trim().toLowerCase();
  if (!raw || raw === 'default' || raw === 'null' || raw === 'undefined') return '';
  return normalizeTenant(raw);
}

async function findShopByLicenseKey(key) {
  const clean = String(key || '').trim().toUpperCase();
  if (!clean) return null;
  const r = await query(
    `SELECT domain, client_name, product_code, status, license_key, expires_at FROM saas_domains WHERE UPPER(COALESCE(license_key, '')) = $1 LIMIT 1`,
    [clean]
  ).catch(() => ({ rows: [] }));
  const row = r.rows[0] || null;
  if (!row || !row.domain) return null;
  // Fake/legacy layers may ignore the WHERE; never trust a row whose
  // stored key does not exactly match the presented key.
  if (String(row.license_key || '').trim().toUpperCase() !== clean) return null;
  return row;
}

async function shopDisplayName(domain, fallback = '') {
  const r = await query(
    `SELECT shop_name FROM mba_demo_requests WHERE LOWER(demo_domain) = $1 ORDER BY created_at DESC LIMIT 1`,
    [String(domain || '').toLowerCase()]
  ).catch(() => ({ rows: [] }));
  return String(r.rows[0]?.shop_name || fallback || '').trim();
}

function canonicalSaasProduct(code = 'PHM') {
  const c = String(code || 'PHM').toUpperCase().trim();
  if (['SCH', 'SCHOOL', 'MAD', 'MADRASA'].includes(c)) return 'SCH';
  if (['RES', 'HOS', 'HOT', 'RESTAURANT', 'HOSPITALITY'].includes(c)) return 'RES';
  if (['SHP', 'SHOPIGO', 'BAG', 'CHK', 'RETAIL', 'GROCERY'].includes(c)) return 'SHP';
  if (['RICE', 'HUMRAZ', 'RICE_COMMISSION', 'AARHTI'].includes(c)) return 'RICE';
  if (['GHAR', 'GHAR_KHARCHA', 'FAMILY'].includes(c)) return 'GHAR';
  return 'PHM';
}

const ipGeoCache = new Map();
function isPublicIp(ip) {
  if (!ip) return false;
  if (ip === '::1' || ip === '127.0.0.1' || ip === '0.0.0.0') return false;
  if (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|fe80:|fc00:|fd00:)/i.test(ip)) return false;
  return true;
}

async function resolveGeoForIp(ipAddr, req) {
  const hdrCountry = String(req.headers['cf-ipcountry'] || req.headers['x-vercel-ip-country'] || '').trim().toUpperCase().slice(0, 8);
  const hdrCity = String(req.headers['cf-ipcity'] || req.headers['x-vercel-ip-city'] || '').trim().slice(0, 64);
  const hdrRegion = String(req.headers['cf-region'] || req.headers['x-vercel-ip-country-region'] || '').trim().slice(0, 64);

  if (hdrCity && hdrCountry) {
    return { country: hdrCountry, region: hdrRegion, city: hdrCity };
  }

  const cached = ipAddr ? ipGeoCache.get(ipAddr) : null;
  if (cached && Date.now() - cached.ts < 24 * 3600 * 1000) {
    return {
      country: hdrCountry || cached.country || 'PK',
      region: hdrRegion || cached.region || '',
      city: hdrCity || cached.city || '',
    };
  }

  let country = hdrCountry || 'PK';
  let region = hdrRegion || '';
  let city = hdrCity || '';

  if (isPublicIp(ipAddr)) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1400);
    try {
      const geoRes = await fetch(`https://ipwho.is/${encodeURIComponent(ipAddr)}`, { signal: controller.signal });
      if (geoRes.ok) {
        const g = await geoRes.json();
        if (g && g.success !== false) {
          country = String(g.country_code || country || 'PK').toUpperCase().slice(0, 8);
          region = String(g.region || region || '').slice(0, 64);
          city = String(g.city || city || '').slice(0, 64);
        }
      }
    } catch {
      // Non-fatal fallback
    } finally {
      clearTimeout(timer);
    }
  }

  if (ipAddr) {
    ipGeoCache.set(ipAddr, { country, region, city, ts: Date.now() });
  }
  return { country, region, city };
}

function evaluateIpTrialRow(ipRow) {
  if (!ipRow || !ipRow.expires_at) {
    return { isLocked: true, status: 'unactivated', effectiveStatus: 'suspended', daysRemaining: 0, graceDaysRemaining: 0, expiresAt: 'Unactivated', isTrial: true };
  }
  if (ipRow.status === 'revoked') {
    return {
      isLocked: true,
      status: 'revoked',
      effectiveStatus: 'suspended',
      daysRemaining: 0,
      graceDaysRemaining: 0,
      expiresAt: ipRow.expires_at ? new Date(ipRow.expires_at).toISOString().split('T')[0] : 'REVOKED',
      isTrial: true,
    };
  }
  const exp = new Date(ipRow.expires_at);
  const diffMs = exp.getTime() - Date.now();
  const expStr = exp.toISOString().split('T')[0];
  if (diffMs <= 0) {
    return { isLocked: true, status: 'expired', effectiveStatus: 'suspended', daysRemaining: 0, graceDaysRemaining: 0, expiresAt: expStr, isTrial: true };
  }
  const daysRemaining = Math.ceil(diffMs / (1000 * 86400));
  if (daysRemaining > 7) {
    return { isLocked: false, status: 'trial', effectiveStatus: 'active', daysRemaining, graceDaysRemaining: 0, expiresAt: expStr, isTrial: true };
  }
  return { isLocked: false, status: 'trial', effectiveStatus: 'expiring_soon', daysRemaining, graceDaysRemaining: 0, expiresAt: expStr, isTrial: true };
}

function evaluateSaasRow(row) {
  if (!row) return { isLocked: true, status: 'unactivated', effectiveStatus: 'suspended', daysRemaining: 0, graceDaysRemaining: 0 };
  if (row.status === 'revoked') {
    return {
      isLocked: true,
      status: 'revoked',
      effectiveStatus: 'suspended',
      daysRemaining: 0,
      graceDaysRemaining: 0,
      expiresAt: row.expires_at ? new Date(row.expires_at).toISOString().split('T')[0] : 'REVOKED',
      isTrial: false,
    };
  }
  if (row.status === 'unactivated' || !row.expires_at) {
    return {
      isLocked: true,
      status: 'unactivated',
      effectiveStatus: 'suspended',
      daysRemaining: 0,
      graceDaysRemaining: 0,
      expiresAt: 'Unactivated',
      isTrial: false,
    };
  }

  const now = new Date();
  now.setUTCHours(0, 0, 0, 0);
  const exp = new Date(row.expires_at);
  const expStr = exp.getUTCFullYear() >= 2090 ? 'lifetime' : exp.toISOString().split('T')[0];
  if (expStr === 'lifetime') {
    return {
      isLocked: false,
      status: 'active',
      effectiveStatus: 'active',
      daysRemaining: 9999,
      graceDaysRemaining: 7,
      expiresAt: 'lifetime',
      isTrial: false,
    };
  }

  const expDay = new Date(exp);
  expDay.setUTCHours(0, 0, 0, 0);
  const daysRemaining = Math.ceil((expDay.getTime() - now.getTime()) / (1000 * 86400));
  const isTrial = row.status === 'trial';
  const graceAllowed = isTrial ? 0 : 7;

  if (daysRemaining > 7) {
    return { isLocked: false, status: row.status, effectiveStatus: 'active', daysRemaining, graceDaysRemaining: graceAllowed, expiresAt: expStr, isTrial };
  }
  if (daysRemaining >= 0) {
    return { isLocked: false, status: row.status, effectiveStatus: 'expiring_soon', daysRemaining, graceDaysRemaining: graceAllowed, expiresAt: expStr, isTrial };
  }
  const graceLeft = Math.max(0, graceAllowed + daysRemaining);
  if (graceLeft > 0) {
    return { isLocked: false, status: 'grace_period', effectiveStatus: 'grace_period', daysRemaining, graceDaysRemaining: graceLeft, expiresAt: expStr, isTrial };
  }
  return { isLocked: true, status: 'expired', effectiveStatus: 'suspended', daysRemaining, graceDaysRemaining: 0, expiresAt: expStr, isTrial };
}

function isMasterAuthorized(req) {
  const headerSecret = String(req.headers['x-mba-secret'] || req.headers['x-mba-admin-secret'] || '').trim();
  if (MBA_MASTER_SECRET && headerSecret && timingSafeEqualStr(headerSecret, MBA_MASTER_SECRET)) return true;
  const authHeader = String(req.headers['authorization'] || '');
  const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  if (bearer) {
    try {
      const dec = jwt.verify(bearer, JWT_SECRET);
      if (dec && dec.role === 'mba_super_admin') return true;
    } catch { /* ignore invalid bearer token */ }
  }
  return false;
}

// Tenant authorization (JWT tenant_session / user JWT / master / stored license key)
const tenantAuth = createTenantAuth({
  query, jwtSecret: JWT_SECRET, normalizeTenant,
  allowLegacy: ALLOW_LEGACY_UNAUTH_SYNC,
  audit: (req, ev, dom, det) => auditLog(query, req, ev, dom, det),
});
const authenticateToken = tenantAuth.requireUser;
// Device approval gate runs right after tenant auth on every
// requireTenant route (sync/data): desktop devices must be approved
// in the master admin panel; web devices auto-approve. See devices.js.
const deviceGate = createDeviceGate({
  query,
  audit: (req, ev, dom, det) => auditLog(query, req, ev, dom, det),
});
const requireTenant = (getDomain) => {
  const tenantMw = tenantAuth.requireTenantDomain(getDomain || ((req) => getTenantFromReq(req)));
  return (req, res, next) => tenantMw(req, res, (err) => (err ? next(err) : deviceGate(req, res, next)));
};

// Rate limiters for credential endpoints
const loginLimiter = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 15, keyFn: (req) => `${req.ip || ''}:${String(req.body?.username || '').toLowerCase()}` });
const recoveryLimiter = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 10 });
const otpRequestLimiter = createRateLimiter({ windowMs: 60 * 60 * 1000, max: 5, keyFn: (req) => `${req.ip || ''}:${String(req.body?.domain || '').toLowerCase()}:${String(req.body?.email || '').toLowerCase()}` });
const signupLimiter = createRateLimiter({ windowMs: 60 * 60 * 1000, max: 10 });
const licenseLimiter = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 20 });
const renewLimiter = createRateLimiter({ windowMs: 60 * 60 * 1000, max: 10, keyFn: (req) => `${req.ip || ''}:${String(req.body?.domain || req.body?.tenant || req.query?.domain || '').toLowerCase()}` });
const snapshotAdminLimiter = createRateLimiter({ windowMs: 60 * 60 * 1000, max: 30 });
const qrOrderLimiter = createRateLimiter({ windowMs: 60 * 1000, max: 30 });

function clientIp(req) {
  return String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || req.ip || '').split(',')[0].trim().slice(0, 64);
}

// ─────────────────────────────────────────────────────────────
// 1. SYSTEM, HEALTH & WI-FI / HARDWARE DISCOVERY
// ─────────────────────────────────────────────────────────────
app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    system: 'MBA Soft Hub Master Multi-Tenant ERP Cloud',
    version: '3.0.0',
    modules: ['pharmigo', 'restaurant', 'school', 'shopigo', 'humraz-rice'],
    timestamp: new Date().toISOString(),
    uptime: Math.round(process.uptime()),
    database: 'PostgreSQL Active',
    emailOtp: validateResendConfig().configured ? 'configured' : 'not_configured',
  });
});

app.get('/api/hwid', (req, res) => {
  res.json(getLocalMachineHwid());
});

app.get('/api/server-info', (req, res) => {
  if (isPublicIp(clientIp(req)) && !isMasterAuthorized(req)) {
    return res.status(403).json({ ok: false, error: 'Forbidden' });
  }
  const nets = os.networkInterfaces();
  const ips = [];
  for (const name of Object.keys(nets)) {
    for (const net of nets[name] || []) {
      if (!net.internal && net.family === 'IPv4' && !net.address.startsWith('169.254')) {
        ips.push({ name, address: net.address });
      }
    }
  }
  ips.sort((a, b) => {
    const aScore = a.address.startsWith('192.168.') ? 2 : a.address.startsWith('10.') ? 1 : 0;
    const bScore = b.address.startsWith('192.168.') ? 2 : b.address.startsWith('10.') ? 1 : 0;
    return bScore - aScore;
  });
  const primaryIp = ips[0] ? ips[0].address : 'localhost';
  const hwidInfo = getLocalMachineHwid();

  res.json({
    ok: true,
    port: PORT,
    primaryIp,
    ips,
    localUrl: `http://localhost:${PORT}`,
    networkUrl: `http://${primaryIp}:${PORT}`,
    webPortalUrl: `http://${primaryIp}:5174`,
    ...hwidInfo,
  });
});

// ─────────────────────────────────────────────────────────────
// 2. AUTHENTICATION & USERS
// ─────────────────────────────────────────────────────────────
app.post('/api/auth/login', loginLimiter.middleware, async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) {
      return res.status(400).json({ error: 'Username and password required' });
    }

    const result = await query(
      `SELECT u.*, t.name as tenant_name, t.tier as tenant_tier 
       FROM users u 
       LEFT JOIN tenants t ON u.tenant_id = t.id 
       WHERE u.username = $1 AND u.is_active = true`,
      [username]
    );

    if (result.rows.length === 0) {
      auditLog(query, req, 'login_failed', '', { username }).catch(() => {});
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const user = result.rows[0];
    const match = user.password_hash ? await bcrypt.compare(password, user.password_hash).catch(() => false) : false;
    if (!match) {
      auditLog(query, req, 'login_failed', '', { username }).catch(() => {});
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const tenantSlugRes = await query(`SELECT slug FROM tenants WHERE id = $1 LIMIT 1`, [user.tenant_id]).catch(() => ({ rows: [] }));
    const tenantSlug = String(tenantSlugRes.rows?.[0]?.slug || '');
    const token = jwt.sign(
      {
        id: user.id,
        username: user.username,
        role: user.role,
        tenant_id: user.tenant_id,
        ...(tenantSlug.includes('.') ? { domain: tenantSlug } : {}),
      },
      JWT_SECRET,
      { expiresIn: '7d' }
    );
    auditLog(query, req, 'login_success', tenantSlug, { username: user.username }).catch(() => {});

    res.json({
      ok: true,
      token,
      user: {
        id: user.id,
        username: user.username,
        role: user.role,
        tenant_id: user.tenant_id,
        tenant_name: user.tenant_name,
        tenant_tier: user.tenant_tier,
      },
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/auth/me', authenticateToken, async (req, res) => {
  try {
    const result = await query(
      `SELECT id, tenant_id, username, role, is_active FROM users WHERE id = $1`,
      [req.user.id]
    );
    if (result.rows.length === 0) return res.status(404).json({ error: 'User not found' });
    res.json({ ok: true, user: result.rows[0] });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─────────────────────────────────────────────────────────────
// 3. LICENSING & SAAS SUBSCRIPTIONS
// ─────────────────────────────────────────────────────────────
app.get('/api/licenses', async (req, res) => {
  if (!isMasterAuthorized(req)) {
    return res.status(401).json({ ok: false, error: 'Unauthorized: Valid Master Secret required' });
  }
  try {
    const result = await query(`SELECT * FROM licenses ORDER BY id DESC`);
    res.json({ ok: true, licenses: result.rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/licenses/validate', licenseLimiter.middleware, async (req, res) => {
  try {
    const rawKey = String(req.body?.license_key || '').trim().toUpperCase();
    const rawHwid = String(req.body?.hwid || '').trim().toUpperCase();
    const hwid8 = rawHwid.replace(/[^A-Z0-9]/g, '').slice(-8);
    if (!rawKey) return res.status(400).json({ error: 'License key is required' });

    const ipAddr = String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || req.ip || '').split(',')[0].trim().slice(0, 64);
    const country = String(req.headers['cf-ipcountry'] || req.headers['x-vercel-ip-country'] || 'PK').trim().toUpperCase().slice(0, 8);

    // 1. Check D:\school Legacy HWID Keygen table (MBA-*)
    const legRes = await query(`SELECT * FROM mba_legacy_hwid_keys WHERE license_key = $1 LIMIT 1`, [rawKey]).catch(() => ({ rows: [] }));
    if (legRes.rows.length > 0) {
      const lic = legRes.rows[0];
      if (lic.status !== 'active') {
        return res.status(403).json({ ok: false, valid: false, message: `License is ${lic.status}` });
      }
      if (lic.expires_at && new Date(lic.expires_at).getTime() < Date.now()) {
        return res.status(403).json({ ok: false, valid: false, message: 'License has expired' });
      }
      if (lic.hwid_short && hwid8 && lic.hwid_short !== 'ANYPC' && lic.hwid_short !== hwid8) {
        return res.status(403).json({ ok: false, valid: false, message: `Hardware ID mismatch (${lic.hwid_short} vs ${hwid8})` });
      }
      await query(`UPDATE mba_legacy_hwid_keys SET updated_at = now() WHERE id = $1`, [lic.id]).catch(() => {});
      await query(
        `INSERT INTO mba_activity_logs (product_code, event_type, hwid_hash, ip_address, country, details) VALUES ($1, 'legacy_validated', $2, $3, $4, $5::jsonb)`,
        [lic.product_code || 'PHM', rawHwid || hwid8, ipAddr, country, JSON.stringify({ license_key: rawKey })]
      ).catch(() => {});
      return res.json({ ok: true, valid: true, source: 'legacy', tier: lic.product_code, expires_at: lic.expires_at });
    }

    // 2. Check V2 Desktop Ed25519 Licenses table (MBASH-*)
    const v2Res = await query(`SELECT * FROM mba_desktop_licenses WHERE license_key = $1 LIMIT 1`, [rawKey]).catch(() => ({ rows: [] }));
    if (v2Res.rows.length > 0) {
      const v2 = v2Res.rows[0];
      if (v2.status !== 'active') {
        return res.status(403).json({ ok: false, valid: false, message: `License is ${v2.status}` });
      }
      if (v2.expires_at && new Date(v2.expires_at).getTime() < Date.now()) {
        return res.status(403).json({ ok: false, valid: false, message: 'License has expired' });
      }
      const bound = Array.isArray(v2.bound_hwids) ? [...v2.bound_hwids] : [];
      const hwidNorm = rawHwid || hwid8;
      if (hwidNorm && !bound.includes(hwidNorm)) {
        if (bound.length >= (v2.max_pcs || 1)) {
          return res.status(403).json({ ok: false, valid: false, message: `License bound to ${bound.length}/${v2.max_pcs || 1} PC(s).` });
        }
        bound.push(hwidNorm);
        await query(`UPDATE mba_desktop_licenses SET bound_hwids = $1::jsonb, updated_at = now() WHERE id = $2`, [JSON.stringify(bound), v2.id]).catch(() => {});
      }
      await query(
        `INSERT INTO mba_activity_logs (product_code, event_type, hwid_hash, ip_address, country, details) VALUES ($1, 'v2_validated', $2, $3, $4, $5::jsonb)`,
        [v2.product_code || 'BADUB', rawHwid || hwid8, ipAddr, country, JSON.stringify({ license_key: rawKey })]
      ).catch(() => {});
      return res.json({ ok: true, valid: true, source: 'v2', tier: v2.plan_name || v2.product_code, expires_at: v2.expires_at });
    }

    // 3. Fallback: classic licenses table
    const result = await query(`SELECT * FROM licenses WHERE license_key = $1`, [rawKey]);
    if (result.rows.length === 0) {
      return res.status(404).json({ ok: false, valid: false, message: 'Invalid License Key' });
    }

    const lic = result.rows[0];
    if (lic.status !== 'active') {
      return res.status(403).json({ ok: false, valid: false, message: `License is ${lic.status}` });
    }

    if (lic.expires_at && new Date(lic.expires_at) < new Date()) {
      return res.status(403).json({ ok: false, valid: false, message: 'License has expired' });
    }

    // Bind HWID if empty
    if (!lic.machine_hwid && rawHwid) {
      await query(`UPDATE licenses SET machine_hwid = $1, activated_at = now() WHERE id = $2`, [rawHwid, lic.id]);
      lic.machine_hwid = rawHwid;
    }

    res.json({
      ok: true,
      valid: true,
      tier: lic.tier,
      expires_at: lic.expires_at,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Cloud status / check compatibility endpoint (Supports both Desktop HWID and Cloud SaaS Domain)
app.get(['/api/license/cloud-status', '/api/license/check'], async (req, res) => {
  try {
    const domain = req.query.domain ? normalizeTenant(req.query.domain) : null;
    if (domain) {
      let saasRes = await query(`SELECT * FROM saas_domains WHERE domain = $1 LIMIT 1`, [domain]);
      if (saasRes.rows.length === 0) {
        // Legacy pharma-base tenants resolve by their pharmigo-base twin.
        for (const alias of phmEquivalentDomains(domain)) {
          if (alias === domain) continue;
          const aliasRes = await query(`SELECT * FROM saas_domains WHERE domain = $1 LIMIT 1`, [alias]).catch(() => ({ rows: [] }));
          if (aliasRes.rows.length > 0) { saasRes = aliasRes; break; }
        }
      }
      if (saasRes.rows.length > 0) {
        const row = saasRes.rows[0];
        const evalRes = evaluateSaasRow(row);
        return res.json({
          ok: true,
          mode: 'saas',
          domain,
          status: evalRes.status === 'revoked' ? 'revoked' : (evalRes.isLocked ? 'expired' : 'active'),
          ...evalRes,
          clientName: row.client_name,
        });
      }
    }

    const hwidRaw = String(req.query.hwid || '').trim().toUpperCase();
    const hwid8 = hwidRaw.replace(/[^A-Z0-9]/g, '').slice(-8);
    if (hwid8) {
      const legRes = await query(
        `SELECT * FROM mba_legacy_hwid_keys WHERE hwid_short = $1 OR license_key = $2 ORDER BY updated_at DESC LIMIT 1`,
        [hwid8, hwidRaw]
      ).catch(() => ({ rows: [] }));
      if (legRes.rows.length > 0) {
        const lr = legRes.rows[0];
        return res.json({
          ok: true,
          mode: 'legacy',
          status: lr.status,
          clientName: lr.customer_name,
          expiresAt: lr.expires_at,
        });
      }
    }

    const result = await query(`SELECT * FROM licenses WHERE machine_hwid = $1 OR machine_hwid = $2 LIMIT 1`, [hwidRaw, hwid8]);
    if (result.rows.length > 0) {
      res.json({ ok: true, status: result.rows[0].status, expiresAt: result.rows[0].expires_at });
    } else {
      res.json({ ok: true, status: 'unactivated', isLocked: true, exists: false, notFound: true });
    }
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ── CLOUD SAAS DOMAIN PORTAL LICENSING & ADMIN CONTROL ──
// 1. Public Portal Check + Live Heartbeat (Called by web/mobile SaaS clients on any device)
async function handleSaasStatusOrHeartbeat(req, res) {
  try {
    let domain = normalizeTenant(req.query.domain || req.query.tenant || req.body?.domain || req.headers['x-tenant-id']);
    const productCode = String(req.query.product || req.body?.productCode || req.body?.product || 'PHM').toUpperCase();
    const clientApp = String(req.query.app || req.body?.app || '').trim().slice(0, 64);
    const ipAddr = String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || req.ip || '').split(',')[0].trim().slice(0, 64);
    const country = String(req.headers['cf-ipcountry'] || req.headers['x-vercel-ip-country'] || 'PK').trim().toUpperCase().slice(0, 8);

    let result = await query(`SELECT * FROM saas_domains WHERE domain = $1`, [domain]);
    if (result.rows.length === 0) {
      // Pharmigo portal-host migration: a tenant minted on the legacy
      // pharma base must still resolve when a client asks by its
      // pharmigo-base twin (and vice versa). Exact match always wins;
      // the alias is only a fallback, and the stored domain becomes
      // canonical for the rest of the response.
      for (const alias of phmEquivalentDomains(domain)) {
        if (alias === domain) continue;
        const aliasRes = await query(`SELECT * FROM saas_domains WHERE domain = $1`, [alias]).catch(() => ({ rows: [] }));
        if (aliasRes.rows.length > 0) {
          result = aliasRes;
          domain = aliasRes.rows[0].domain;
          break;
        }
      }
    }
    const nowMs = Date.now();
    let shouldLogHeartbeat = false;
    let eventName = 'saas_heartbeat';

    const SHARED_ROOT_HOSTS = new Set([
      'pharmigo.mbasofthub.com', 'pharma.mbasofthub.com',
      'restaurant.mbasofthub.com', 'shopigo.mbasofthub.com',
      'instisedu.mbasofthub.com', 'school.mbasofthub.com',
      'humraz.mbasofthub.com',
    ]);
    if (result.rows.length === 0 && !SHARED_ROOT_HOSTS.has(domain)) {
      // Unknown tenant: explicit not-found. Never auto-register (that minted
      // branded portals for fake slugs and caused duplicate-slug signups).
      const demoCheck = await query(
        `SELECT id FROM mba_demo_requests WHERE LOWER(demo_domain) = ANY($1::text[]) LIMIT 1`, [phmEquivalentDomains(domain)]
      ).catch(() => ({ rows: [] }));
      if (demoCheck.rows.length === 0) {
        auditLog(query, req, 'saas_portal_unknown', domain, { productCode }).catch(() => {});
        return res.json({
          ok: true,
          exists: false,
          domain,
          productCode,
          isLocked: true,
          status: 'not_found',
          effectiveStatus: 'suspended',
          daysRemaining: 0,
          graceDaysRemaining: 0,
          expiresAt: 'Unactivated',
          isTrial: false,
          ipTrialUsed: false,
          trialDaysAvailable: 0,
          serverUtc: new Date().toISOString(),
        });
      }
      // Demo request exists but domain row missing (legacy): fall through to
      // a locked response without creating registry rows here.
      return res.json({
        ok: true,
        exists: true,
        domain,
        productCode,
        isLocked: true,
        status: 'unactivated',
        effectiveStatus: 'suspended',
        daysRemaining: 0,
        graceDaysRemaining: 0,
        expiresAt: 'Unactivated',
        isTrial: false,
        ipTrialUsed: false,
        trialDaysAvailable: 30,
        serverUtc: new Date().toISOString(),
      });
    }
    if (result.rows.length === 0) {
      // Shared root host (the multi-tenant portal itself): register once.
      result = await query(
        `INSERT INTO saas_domains (domain, client_name, product_code, status, last_ip, last_country, ping_count, client_app, last_seen_at)
         VALUES ($1, $2, $3, 'unactivated', $4, $5, 1, $6, now())
         ON CONFLICT (domain) DO UPDATE SET last_seen_at = now(), last_ip = $4, last_country = $5, ping_count = COALESCE(saas_domains.ping_count, 0) + 1
         RETURNING *`,
        [domain, defaultClientNameForProduct(domain, productCode), productCode, ipAddr, country, clientApp]
      );
      shouldLogHeartbeat = true;
      eventName = 'saas_portal_registered';
    } else {
      const existingRow = result.rows[0];
      const prevSeenMs = existingRow.last_seen_at ? new Date(existingRow.last_seen_at).getTime() : 0;
      if (!prevSeenMs || nowMs - prevSeenMs > 15 * 60 * 1000) {
        shouldLogHeartbeat = true;
      }
      const isWrongUnactivatedName =
        existingRow.status === 'unactivated' &&
        (existingRow.product_code !== productCode || /Pharmacy$/i.test(existingRow.client_name || '')) &&
        productCode !== 'PHM';
      if (isWrongUnactivatedName) {
        result = await query(
          `UPDATE saas_domains SET product_code = $2, client_name = $3, last_ip = $4, last_country = $5, ping_count = COALESCE(ping_count, 0) + 1, client_app = COALESCE(NULLIF($6, ''), client_app), last_seen_at = now() WHERE domain = $1 RETURNING *`,
          [domain, productCode, defaultClientNameForProduct(domain, productCode), ipAddr, country, clientApp]
        ).catch(() => result);
      } else {
        result = await query(
          `UPDATE saas_domains SET last_ip = $2, last_country = $3, ping_count = COALESCE(ping_count, 0) + 1, client_app = COALESCE(NULLIF($4, ''), client_app), last_seen_at = now() WHERE domain = $1 RETURNING *`,
          [domain, ipAddr, country, clientApp]
        ).catch(() => result);
      }
    }

    const row = result.rows[0];
    const demoReqQ = await query(
      `SELECT shop_name, city, admin_user, created_at FROM mba_demo_requests WHERE LOWER(demo_domain) = $1 ORDER BY created_at DESC LIMIT 1`,
      [domain.toLowerCase()]
    ).catch(() => ({ rows: [] }));
    const demoReq = demoReqQ.rows[0] || null;
    const resolvedClientName = demoReq?.shop_name || row.client_name;

    if (shouldLogHeartbeat) {
      await query(
        `INSERT INTO mba_activity_logs (product_code, event_type, domain, ip_address, country, details) VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
        [row.product_code || productCode, eventName, domain, ipAddr, country, JSON.stringify({ status: row.status, clientName: resolvedClientName })]
      ).catch(() => {});
    }

    const userAgent = String(req.headers['user-agent'] || '').slice(0, 200);
    const canonProd = canonicalSaasProduct(row.product_code || productCode);
    const evalRes = evaluateSaasRow(row);
    // License key is a credential: include it in status responses ONLY for
    // the tenant itself (valid tenant token) or master admin.
    let statusPrivileged = isMasterAuthorized(req);
    if (!statusPrivileged && row.license_key) {
      const auth = await tenantAuth.resolveAuth(req, row.domain).catch(() => ({ ok: false }));
      statusPrivileged = !!auth.ok;
    }
    const statusLicense = statusPrivileged && row.license_key ? { licenseKey: row.license_key } : {};

    // 1. If Domain is explicitly REVOKED by admin -> locked
    if (row.status === 'revoked') {
      return res.json({
        ok: true,
        exists: true,
        domain: row.domain,
        domainHash: computeDomainHash8(row.domain),
        clientName: resolvedClientName,
        city: demoReq?.city || '',
        productCode: row.product_code,
        planTier: row.plan_tier,
        maxBranches: row.max_branches,
        maxCounters: row.max_counters,
        serverUtc: new Date().toISOString(),
        ...statusLicense,
        ...evalRes,
      });
    }

    // 2. If Domain has a Paid Active License (not expired) -> unlocked for ALL authorized users/IPs!
    if (row.status === 'active' && !evalRes.isLocked) {
      return res.json({
        ok: true,
        exists: true,
        domain: row.domain,
        domainHash: computeDomainHash8(row.domain),
        clientName: resolvedClientName,
        city: demoReq?.city || '',
        productCode: row.product_code,
        planTier: row.plan_tier,
        maxBranches: row.max_branches,
        maxCounters: row.max_counters,
        serverUtc: new Date().toISOString(),
        ...statusLicense,
        ...evalRes,
      });
    }

    // 3. Otherwise, check strict 1-Trial-per-IP-per-Software in `saas_ip_trials`!
    const ipTrialQ = await query(
      `SELECT * FROM saas_ip_trials WHERE ip_address = $1 AND product_code = $2 LIMIT 1`,
      [ipAddr, canonProd]
    ).catch(() => ({ rows: [] }));

    if (ipTrialQ.rows.length > 0) {
      const ipRow = ipTrialQ.rows[0];
      const ipEval = evaluateIpTrialRow(ipRow);
      const sharedRootHosts = new Set([
        'pharmigo.mbasofthub.com', 'pharma.mbasofthub.com',
        'restaurant.mbasofthub.com', 'shopigo.mbasofthub.com',
        'instisedu.mbasofthub.com', 'school.mbasofthub.com',
        'humraz.mbasofthub.com',
      ]);
      const claimedDom = String(ipRow.domain || '').toLowerCase();
      const reqDom = String(domain || '').toLowerCase();
      const sameClaimedDomain = !claimedDom || isEquivalentTenantDomain(claimedDom, reqDom) || sharedRootHosts.has(reqDom);
      // Update live telemetry & auto-mark expired if needed (preserve original claimed shop domain!)
      const nextStatus = ipRow.status === 'trial' && ipEval.status === 'expired' ? 'expired' : ipRow.status;
      await query(
        `UPDATE saas_ip_trials
         SET last_seen_at = now(),
             ping_count = COALESCE(ping_count, 0) + 1,
             status = $3,
             user_agent = COALESCE(NULLIF($4, ''), user_agent)
         WHERE id = $1 AND product_code = $2`,
        [ipRow.id, canonProd, nextStatus, userAgent]
      ).catch(() => {});

      if (!sameClaimedDomain && row.status !== 'trial') {
        return res.json({
          ok: true,
          domain: row.domain,
          domainHash: computeDomainHash8(row.domain),
          clientName: resolvedClientName,
          city: demoReq?.city || '',
          productCode: row.product_code || canonProd,
          planTier: row.plan_tier,
          maxBranches: row.max_branches,
          maxCounters: row.max_counters,
            ipAddress: ipAddr,
          ipTrialUsed: true,
          trialClaimedOnDomain: ipRow.domain,
          trialDaysAvailable: 0,
          ...statusLicense,
          serverUtc: new Date().toISOString(),
          isLocked: true,
          status: 'unactivated',
          effectiveStatus: 'suspended',
          daysRemaining: 0,
          graceDaysRemaining: 0,
          expiresAt: 'Unactivated',
          isTrial: false,
        });
      }

      if (ipRow.status === 'converted') {
        return res.json({
          ok: true,
          domain: row.domain,
          domainHash: computeDomainHash8(row.domain),
          clientName: resolvedClientName || ipRow.client_name,
          city: demoReq?.city || ipRow.city || '',
          productCode: row.product_code,
          planTier: row.plan_tier,
          maxBranches: row.max_branches,
          maxCounters: row.max_counters,
            ipAddress: ipAddr,
          location: [ipRow.city, ipRow.country].filter(Boolean).join(', '),
          ipTrialUsed: true,
          trialScope: 'ip',
          serverUtc: new Date().toISOString(),
          ...evalRes,
        });
      }

      return res.json({
        ok: true,
        exists: true,
        domain: row.domain,
        domainHash: computeDomainHash8(row.domain),
        clientName: resolvedClientName || ipRow.client_name,
        city: demoReq?.city || ipRow.city || '',
        productCode: row.product_code || canonProd,
        planTier: 'ip_trial_30d',
        maxBranches: row.max_branches,
        maxCounters: row.max_counters,
        ipAddress: ipAddr,
        location: [ipRow.city, ipRow.country].filter(Boolean).join(', '),
        ipTrialUsed: true,
        trialScope: 'ip',
        trialDaysAvailable: 30,
        serverUtc: new Date().toISOString(),
        ...statusLicense,
        ...ipEval,
      });
    }

    // 4. Legacy domain-level admin-granted trial fallback
    if (row.status === 'trial' && !evalRes.isLocked) {
      return res.json({
        ok: true,
        exists: true,
        domain: row.domain,
        domainHash: computeDomainHash8(row.domain),
        clientName: resolvedClientName,
        city: demoReq?.city || '',
        productCode: row.product_code,
        planTier: row.plan_tier,
        maxBranches: row.max_branches,
        maxCounters: row.max_counters,
        ipAddress: ipAddr,
        trialScope: 'domain',
        trialDaysAvailable: 30,
        serverUtc: new Date().toISOString(),
        ...statusLicense,
        ...evalRes,
      });
    }

    // 5. Unactivated / IP has NOT used a trial for this software yet -> allow 1-Month (30-Day) Trial button!
    res.json({
      ok: true,
      exists: true,
      domain: row.domain,
      domainHash: computeDomainHash8(row.domain),
      clientName: resolvedClientName,
      city: demoReq?.city || '',
      productCode: row.product_code,
      planTier: row.plan_tier,
      maxBranches: row.max_branches,
      maxCounters: row.max_counters,
      ...statusLicense,
      ipAddress: ipAddr,
      ipTrialUsed: false,
      trialDaysAvailable: 30,
      serverUtc: new Date().toISOString(),
      isLocked: true,
      status: 'unactivated',
      effectiveStatus: 'suspended',
      daysRemaining: 0,
      graceDaysRemaining: 0,
      expiresAt: 'Unactivated',
      isTrial: false,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
}

app.get('/api/saas/status', handleSaasStatusOrHeartbeat);
app.post('/api/saas/heartbeat', handleSaasStatusOrHeartbeat);

// 2. Start 1-Month (30-Day) Web Trial (Strictly ONCE per IP per Software; never locked if domain has paid key)
app.post('/api/saas/start-trial', signupLimiter.middleware, async (req, res) => {
  try {
    const domain = normalizeTenant(req.body?.domain || req.query?.tenant || req.headers['x-tenant-id']);
    const productCode = String(req.body?.productCode || req.query?.product || 'PHM').toUpperCase();
    const canonProd = canonicalSaasProduct(productCode);
    if (canonProd === 'GHAR') {
      return res.status(403).json({ ok: false, code: 'PRIVATE_PRODUCT', approvalRequired: true, trialGranted: false, message: 'Ghar Kharcha private family software hai — account sirf admin banata hai, public trial nahi hai.' });
    }
    const clientName = req.body?.clientName || defaultClientNameForProduct(domain, productCode);
    const ipAddr = String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || req.ip || '').split(',')[0].trim().slice(0, 64) || '0.0.0.0';
    const userAgent = String(req.headers['user-agent'] || '').slice(0, 200);
    // Desktop trial: one trial per PC per product (web unchanged).
    const trialHwId = cleanHardwareId(req.body?.hardwareId || req.headers['x-mba-hardware-id']);
    if (trialHwId) {
      const hwTrial = await checkHardwareTrial(query, { hardwareId: trialHwId, productCode: canonProd, domain });
      if (!hwTrial.ok) {
        return res.status(403).json({
          ok: false, code: hwTrial.code, status: 'hardware_trial_claimed',
          approvalRequired: true, trialGranted: false,
          existingTrial: { domain: hwTrial.existingDomain || null, expiresAt: hwTrial.expiresAt || null },
          message: hwTrial.message,
        });
      }
    }
    const geo = await resolveGeoForIp(ipAddr, req);
    const country = geo.country || 'PK';
    let existing = await query(`SELECT * FROM saas_domains WHERE domain = $1`, [domain]);
    if (existing.rows.length === 0) {
      // Legacy pharma-base tenant: resolve by its pharmigo-base twin so a
      // trial is never re-minted for the same shop under the new base.
      for (const alias of phmEquivalentDomains(domain)) {
        if (alias === domain) continue;
        const aliasRes = await query(`SELECT * FROM saas_domains WHERE domain = $1`, [alias]).catch(() => ({ rows: [] }));
        if (aliasRes.rows.length > 0) { existing = aliasRes; break; }
      }
    }

    if (existing.rows.length > 0) {
      const row = existing.rows[0];
      if (row.status === 'revoked') {
        return res.status(403).json({ ok: false, message: 'This domain has been revoked by MBA Software Hub.' });
      }
      if (row.status === 'active') {
        const evalRes = evaluateSaasRow(row);
        if (!evalRes.isLocked) {
          return res.json({ ok: true, domain: row.domain, ...evalRes });
        }
      }
      // Preserve existing domain-level trial/expired window even if requested from a different IP
      if ((row.status === 'trial' || row.status === 'expired') && row.expires_at) {
        const evalDom = evaluateIpTrialRow({ status: row.status, expires_at: row.expires_at });
        if (evalDom.isLocked) {
          return res.status(403).json({
            ok: false,
            message: `Free 1-Month (30-Day) Trial already expired for "${domain}" (${evalDom.expiresAt}). Upgrade for $5/month or $120 Lifetime.`,
          });
        }
        return res.json({ ok: true, domain: row.domain, ipTrialUsed: true, trialScope: 'domain', ...evalDom });
      }
    }

    // Strict per-IP check in `saas_ip_trials`
    const existingIp = await query(
      `SELECT * FROM saas_ip_trials WHERE ip_address = $1 AND product_code = $2 LIMIT 1`,
      [ipAddr, canonProd]
    );
    if (existingIp.rows.length > 0) {
      const ipRow = existingIp.rows[0];
      if (ipRow.status === 'revoked') {
        return res.status(403).json({ ok: false, message: 'Trial access from this IP address has been suspended.' });
      }
      const sharedRootHosts = new Set([
        'pharmigo.mbasofthub.com', 'pharma.mbasofthub.com',
        'restaurant.mbasofthub.com', 'shopigo.mbasofthub.com',
        'instisedu.mbasofthub.com', 'school.mbasofthub.com',
        'humraz.mbasofthub.com',
      ]);
      const claimedDom = String(ipRow.domain || '').toLowerCase();
      const reqDom = String(domain || '').toLowerCase();
      if (claimedDom && !isEquivalentTenantDomain(claimedDom, reqDom) && !sharedRootHosts.has(reqDom)) {
        const evalClaimed = evaluateIpTrialRow(ipRow);
        return res.status(403).json({
          ok: false,
          status: 'ip_trial_claimed',
          approvalRequired: true,
          trialGranted: false,
          existingTrial: {
            slug: claimedDom.split('.')[0],
            domain: claimedDom,
            expiresAt: evalClaimed.expiresAt || null,
            daysRemaining: Math.max(0, Number(evalClaimed.daysRemaining || 0)),
          },
          message: `Free 1-Month (30-Day) Trial already claimed on "${ipRow.client_name || ipRow.domain}" from this IP (${ipAddr}). Use your original trial portal or upgrade for $5/month or $120 Lifetime.`,
        });
      }
      const evalIp = evaluateIpTrialRow(ipRow);
      if (evalIp.isLocked) {
        await query(`UPDATE saas_ip_trials SET status = 'expired', last_seen_at = now() WHERE id = $1`, [ipRow.id]).catch(() => {});
        return res.status(403).json({
          ok: false,
          status: 'ip_trial_claimed',
          approvalRequired: true,
          trialGranted: false,
          existingTrial: {
            slug: claimedDom ? claimedDom.split('.')[0] : null,
            domain: claimedDom || null,
            expiresAt: evalIp.expiresAt || null,
            daysRemaining: 0,
          },
          message: `Free 1-Month (30-Day) Trial already used from this IP (${ipAddr}). Upgrade for $5/month or $120 Lifetime!`,
        });
      }
      await query(`UPDATE saas_ip_trials SET last_seen_at = now(), ping_count = COALESCE(ping_count, 0) + 1 WHERE id = $1`, [ipRow.id]).catch(() => {});
      return res.json({
        ok: true,
        message: `1-Month Free Trial already active for your IP (${evalIp.daysRemaining} days remaining)!`,
        domain,
        ipAddress: ipAddr,
        location: [ipRow.city, ipRow.country].filter(Boolean).join(', '),
        ipTrialUsed: true,
        trialScope: 'ip',
        ...evalIp,
      });
    }

    const expDate = new Date(Date.now() + 30 * 86400 * 1000);
    const insIp = await query(
      `INSERT INTO saas_ip_trials (ip_address, product_code, domain, client_name, country, region, city, status, trial_started_at, expires_at, last_seen_at, ping_count, user_agent)
       VALUES ($1, $2, $3, $4, $5, $6, $7, 'trial', now(), $8, now(), 1, $9)
       ON CONFLICT (ip_address, product_code) DO UPDATE SET last_seen_at = now()
       RETURNING *`,
      [ipAddr, canonProd, domain, clientName, country, geo.region || '', geo.city || '', expDate.toISOString(), userAgent]
    );

    const sharedRoots = new Set([
      'pharmigo.mbasofthub.com', 'pharma.mbasofthub.com',
      'restaurant.mbasofthub.com', 'shopigo.mbasofthub.com',
      'instisedu.mbasofthub.com', 'school.mbasofthub.com',
      'humraz.mbasofthub.com',
    ]);
    const isSharedRoot = sharedRoots.has(String(domain || '').toLowerCase());
    await query(
      `INSERT INTO saas_domains (domain, client_name, product_code, status, plan_tier, expires_at, last_ip, last_country, ping_count, last_seen_at, updated_at)
       VALUES ($1, $2, $3, $4, 'demo_trial_30d', $5, $6, $7, 1, now(), now())
       ON CONFLICT (domain) DO UPDATE SET
         status = CASE WHEN saas_domains.status IN ('active','trial','expired') THEN saas_domains.status ELSE EXCLUDED.status END,
         expires_at = CASE WHEN saas_domains.expires_at IS NOT NULL AND saas_domains.status IN ('active','trial','expired') THEN saas_domains.expires_at ELSE EXCLUDED.expires_at END,
         last_ip = $6, last_country = $7, ping_count = COALESCE(saas_domains.ping_count, 0) + 1, updated_at = now(), last_seen_at = now()`,
      [domain, clientName, productCode, isSharedRoot ? 'unactivated' : 'trial', isSharedRoot ? null : expDate.toISOString(), ipAddr, country]
    ).catch(() => {});

    await query(
      `INSERT INTO mba_activity_logs (product_code, event_type, domain, ip_address, country, details) VALUES ($1, 'saas_trial_started', $2, $3, $4, $5::jsonb)`,
      [canonProd, domain, ipAddr, country, JSON.stringify({ days: 30, city: geo.city || '', region: geo.region || '', scope: 'ip_1_month' })]
    ).catch(() => {});

    if (trialHwId) {
      await recordHardwareTrial(query, { hardwareId: trialHwId, productCode: canonProd, domain, expiresAt: expDate.toISOString() });
    }
    const ipRow = insIp.rows[0];
    const evalIp = evaluateIpTrialRow(ipRow);
    res.json({
      ok: true,
      message: `1-Month (30-Day) Free Web Trial activated for ${domain}!`,
      domain,
      ipAddress: ipAddr,
      location: [geo.city, country].filter(Boolean).join(', '),
      ipTrialUsed: true,
      trialScope: 'ip',
      ...evalIp,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 2c. Sirf license key se shop pehchano (domain ki zaroorat nahi).
// Desktop first-run: client sirf key dale, app shop confirm karwaye.
app.post('/api/saas/resolve-key', licenseLimiter.middleware, async (req, res) => {
  try {
    const key = String(req.body?.key || req.body?.licenseKey || '').trim();
    const expectedProduct = String(req.body?.productCode || req.query?.product || '').toUpperCase();
    if (!key) return res.status(400).json({ ok: false, found: false, message: GENERIC_KEY_FAIL_MSG });
    const row = await findShopByLicenseKey(key);
    if (!row || row.status === 'revoked') {
      return res.status(404).json({ ok: false, found: false, message: GENERIC_KEY_FAIL_MSG });
    }
    const check = verifySaasLicenseKeyServer(key, row.domain, expectedProduct, row.license_key || '');
    if (!check.valid) {
      return res.status(400).json({ ok: false, found: false, message: check.message });
    }
    const shopName = await shopDisplayName(row.domain, row.client_name || '');
    return res.json({
      ok: true, found: true, domain: row.domain, shopName,
      productCode: row.product_code || check.productCode || expectedProduct,
      status: row.status, expiresAt: check.expiresAt ? check.expiresAt.toISOString() : row.expires_at,
      message: `Shop mil gayi: ${shopName || row.domain}`,
    });
  } catch (err) {
    return res.status(500).json({ ok: false, found: false, message: 'Server par masla aya — thodi der baad dobara koshish karein.' });
  }
});

// 3. Activate SaaS Domain via License Key (Propagates to ALL phones & laptops opening that domain!)
app.post('/api/saas/activate-key', licenseLimiter.middleware, async (req, res) => {
  try {
    const key = String(req.body?.key || '').trim();
    const expectedProduct = String(req.body?.productCode || req.query?.product || '').toUpperCase();
    // Domain optional hai: key se shop auto-pehchan. Domain diya gaya ho
    // lekin key doosri shop ki ho to key wali shop hi sahi hai — client
    // ko "key ghalat" keh kar confuse nahi karna (2026-12-28 defect).
    let domain = rawTenantInput(req);
    let autoDetected = false;
    const keyShop = await findShopByLicenseKey(key);
    if (keyShop && normalizeTenant(keyShop.domain) !== domain) {
      autoDetected = !!domain;
      domain = normalizeTenant(keyShop.domain);
    }
    // Purana bare-slug tenant ("javedmirza"): poora domain banao aur
    // record migrate karo taake token/sync ek hi domain par hon —
    // client ko tenant dobara banana na pare.
    if (domain && !domain.includes('.')) {
      const bare = domain;
      domain = expandSaasDomain(bare, keyShop?.product_code || expectedProduct || 'PHM');
      await query(`UPDATE saas_domains SET domain = $2, updated_at = now() WHERE LOWER(domain) = $1
                     AND NOT EXISTS (SELECT 1 FROM saas_domains WHERE LOWER(domain) = $2)`, [bare, domain]).catch(() => {});
      await query(`UPDATE mba_demo_requests SET demo_domain = $2 WHERE LOWER(demo_domain) = $1`, [bare, domain]).catch(() => {});
      await query(`UPDATE ghar_sync_store SET tenant_id = $2 WHERE LOWER(tenant_id) = $1`, [bare, domain]).catch(() => {});
    }
    if (!domain) {
      return res.status(400).json({ ok: false, message: GENERIC_KEY_FAIL_MSG });
    }
    const clientName = req.body?.clientName || keyShop?.client_name || defaultClientNameForProduct(domain, expectedProduct || 'PHM');
    const ipAddr = String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || req.ip || '').split(',')[0].trim().slice(0, 64);
    const country = String(req.headers['cf-ipcountry'] || req.headers['x-vercel-ip-country'] || 'PK').trim().toUpperCase().slice(0, 8);

    const existingDom = await query(`SELECT * FROM saas_domains WHERE domain = $1 LIMIT 1`, [domain]).catch(() => ({ rows: [] }));
    if (existingDom.rows.length > 0 && existingDom.rows[0].status === 'revoked') {
      return res.status(403).json({ ok: false, message: 'This domain has been revoked by MBA Software Hub.' });
    }

    const check = verifySaasLicenseKeyServer(key, domain, expectedProduct, existingDom.rows[0]?.license_key || '');
    if (!check.valid) {
      return res.status(400).json({ ok: false, message: check.message });
    }

    const finalProd = check.productCode || expectedProduct || 'PHM';
    // Hardware-bound license: desktop activation binds this PC (limit 1,
    // admin may raise to 2 / reset for transfer). No hardwareId (web)
    // = grandfathered, never blocked.
    const hwBind = await checkAndBindLicenseHardware(query, {
      domain,
      hardwareId: req.body?.hardwareId || req.headers['x-mba-hardware-id'],
      deviceName: req.body?.deviceName || req.headers['x-mba-device-name'] || '',
    });
    if (!hwBind.ok) {
      return res.status(403).json({ ok: false, code: hwBind.code, message: hwBind.message });
    }
    const updated = await query(
      `INSERT INTO saas_domains (domain, client_name, product_code, status, license_key, plan_tier, max_branches, max_counters, expires_at, last_ip, last_country, ping_count, last_seen_at, updated_at)
       VALUES ($1, $2, $3, 'active', $4, $5, $6, $7, $8, $9, $10, 1, now(), now())
       ON CONFLICT (domain) DO UPDATE SET
         client_name = COALESCE(NULLIF($2, ''), saas_domains.client_name),
         product_code = $3,
         status = 'active',
         license_key = $4,
         plan_tier = $5,
         max_branches = $6,
         max_counters = $7,
         expires_at = $8,
         last_ip = $9,
         last_country = $10,
         ping_count = COALESCE(saas_domains.ping_count, 0) + 1,
         updated_at = now(),
         last_seen_at = now()
       RETURNING *`,
      [domain, clientName, finalProd, check.cleanKey, check.planTier, check.maxBranches, check.maxCounters, check.expiresAt.toISOString(), ipAddr, country]
    );

    await query(
      `UPDATE saas_ip_trials SET status = 'converted', expires_at = GREATEST(expires_at, $3), domain = $4 WHERE ip_address = $1 AND product_code = $2`,
      [ipAddr, canonicalSaasProduct(finalProd), check.expiresAt.toISOString(), domain]
    ).catch(() => {});

    await query(
      `INSERT INTO mba_activity_logs (product_code, event_type, domain, ip_address, country, details) VALUES ($1, 'saas_key_activated', $2, $3, $4, $5::jsonb)`,
      [finalProd, domain, ipAddr, country, JSON.stringify({ licenseKey: check.cleanKey })]
    ).catch(() => {});

    const row = updated.rows[0];
    const evalRes = evaluateSaasRow(row);
    const shopName = await shopDisplayName(domain, row.client_name || '');
    // Key hi saboot hai — cloud sync ke liye tenant token bhi do taake
    // app Settings me sirf Cloud Key dal kar jur jaye (username/password
    // na bhi set ho to kaam chale).
    const tenantToken = jwt.sign(
      { purpose: 'tenant_session', domain, tenant: domain, user: 'admin', role: 'admin' },
      JWT_SECRET, { expiresIn: '30d' }
    );
    res.json({
      ok: true,
      message: `Shop "${shopName || domain}" activate ho gayi — expiry ${evalRes.expiresAt === 'lifetime' ? 'Lifetime' : evalRes.expiresAt}.`,
      domain,
      shopName,
      autoDetected,
      clientName: row.client_name,
      tenantToken,
      token: tenantToken,
      portalUrl: `https://${domain}`,
      ...evalRes,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 3b. Tenant Profile Metadata & Verify Portal Ownership (License Key OR Registered Contact)
app.get('/api/saas/tenant-profile', async (req, res) => {
  try {
    const domain = normalizeTenant(req.query?.domain || req.query?.tenant || req.headers['x-tenant-id']);
    if (!domain) return res.status(400).json({ ok: false, error: 'domain is required' });
    const [domRes, reqRes] = await Promise.all([
      query(`SELECT domain, client_name, product_code, status, expires_at FROM saas_domains WHERE domain = $1 LIMIT 1`, [domain]).catch(() => ({ rows: [] })),
      query(`SELECT shop_name, owner_name, city, phone, email, product_code, trial_expires_at, status FROM mba_demo_requests WHERE LOWER(demo_domain) = $1 ORDER BY created_at DESC LIMIT 1`, [domain.toLowerCase()]).catch(() => ({ rows: [] })),
    ]);
    const domRow = domRes.rows[0] || null;
    const reqRow = reqRes.rows[0] || null;
    if (!domRow && !reqRow) return res.json({ ok: false, exists: false, domain });
    // Contact PII only for the tenant itself (token) or master admin.
    let privileged = isMasterAuthorized(req);
    if (!privileged) {
      const auth = await tenantAuth.resolveAuth(req, domain);
      privileged = auth.ok;
    }
    return res.json({
      ok: true,
      exists: true,
      domain,
      shopName: reqRow?.shop_name || domRow?.client_name || '',
      ownerName: privileged ? (reqRow?.owner_name || '') : '',
      city: reqRow?.city || '',
      phone: privileged ? (reqRow?.phone || '') : '',
      email: privileged ? (reqRow?.email || '') : '',
      productCode: reqRow?.product_code || domRow?.product_code || 'PHM',
      status: domRow?.status || reqRow?.status || 'trial',
      expiresAt: domRow?.expires_at || reqRow?.trial_expires_at || null,
    });
  } catch (err) {
    return res.status(500).json({ ok: false, error: 'Profile lookup failed' });
  }
});

function signRecoveryToken(domain, method = 'otp') {
  return jwt.sign({ purpose: 'saas_recovery', domain: normalizeTenant(domain), method }, JWT_SECRET, { expiresIn: '10m' });
}

function verifyRecoveryToken(domain, token) {
  if (!token) return false;
  try {
    const decoded = jwt.verify(String(token), JWT_SECRET);
    return decoded?.purpose === 'saas_recovery' && normalizeTenant(decoded.domain) === normalizeTenant(domain);
  } catch {
    return false;
  }
}

function recoveryTokenMethod(domain, token) {
  try {
    const decoded = jwt.verify(String(token || ''), JWT_SECRET);
    if (decoded?.purpose === 'saas_recovery' && normalizeTenant(decoded.domain) === normalizeTenant(domain)) {
      return String(decoded.method || '');
    }
  } catch { /* ignore */ }
  return '';
}

const GENERIC_RECOVERY_FAIL_MSG = 'Key verify nahi hui — key dobara check karein (License Key MBA-SAAS- se, Recovery Key MBA-REC- se shuru hoti hai). Recovery Key ke sath shop ka domain bhi lazmi hai.';

app.post('/api/saas/verify-recovery', recoveryLimiter.middleware, async (req, res) => {
  try {
    const rawKey = String(req.body?.recoveryKey || req.body?.licenseKey || req.body?.key || '').trim();
    // License key (MBA-SAAS-) se shop auto-pehchan — domain optional.
    // Recovery key (MBA-REC-) ka hash domain se bandha hai, is liye us ke
    // sath domain lazmi hai (key se shop dhoondhna mumkin nahi).
    let domain = rawTenantInput(req);
    let autoDetected = false;
    if (/^MBA-SAAS-/i.test(rawKey)) {
      const keyShop = await findShopByLicenseKey(rawKey);
      if (keyShop && normalizeTenant(keyShop.domain) !== domain) {
        autoDetected = !!domain;
        domain = normalizeTenant(keyShop.domain);
      }
    }
    if (!domain) {
      const isRec = /^MBA-REC-/i.test(rawKey);
      return res.status(400).json({ ok: false, verified: false, needsDomain: true, message: isRec
        ? 'Recovery Key ke sath shop ka domain lazmi hai — Tenant (Shop Domain) me apni shop ka domain likhein (masalan myshop.humraz.mbasofthub.com). License Key hai to domain ki zaroorat nahi, sirf key dal dein.'
        : GENERIC_KEY_FAIL_MSG });
    }
    const upperKey = rawKey.toUpperCase();
    const expectedProduct = String(req.body?.productCode || req.query?.product || '').toUpperCase();
    const ipAddr = String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || req.ip || '').split(',')[0].trim().slice(0, 64);
    const country = String(req.headers['cf-ipcountry'] || req.headers['x-vercel-ip-country'] || 'PK').trim().toUpperCase().slice(0, 8);

    const existing = await query(`SELECT * FROM saas_domains WHERE domain = $1 LIMIT 1`, [domain]).catch(() => ({ rows: [] }));
    const row = existing.rows[0] || null;
    if (row && row.status === 'revoked') {
      return res.status(403).json({ ok: false, verified: false, message: GENERIC_RECOVERY_FAIL_MSG });
    }

    if (!upperKey) {
      return res.status(400).json({ ok: false, verified: false, message: GENERIC_RECOVERY_FAIL_MSG });
    }

    let verified = false;
    let method = 'cloud_key';
    if (row && row.license_key && timingSafeEqualStr(String(row.license_key).trim().toUpperCase(), upperKey) && !evaluateSaasRow(row).isLocked) {
      verified = true;
    } else {
      const check = verifySaasLicenseKeyServer(upperKey, domain, expectedProduct, row?.license_key || '');
      if (check.valid) verified = true;
    }

    if (!verified) {
      const reqRes = await query(
        `SELECT id, recovery_key_hash FROM mba_demo_requests WHERE LOWER(demo_domain) = $1 AND recovery_key_hash <> '' ORDER BY created_at DESC LIMIT 5`,
        [domain.toLowerCase()]
      ).catch(() => ({ rows: [] }));
      if (reqRes.rows.some((r) => verifyTenantSecret(domain, upperKey, r.recovery_key_hash).ok || verifyTenantSecret(domain, rawKey, r.recovery_key_hash).ok)) {
        verified = true;
        method = 'recovery_key';
      }
    }

    if (!verified) {
      return res.status(403).json({ ok: false, verified: false, message: GENERIC_RECOVERY_FAIL_MSG });
    }

    await query(
      `INSERT INTO mba_activity_logs (product_code, event_type, domain, ip_address, country, details) VALUES ($1, 'saas_recovery_verified', $2, $3, $4, $5::jsonb)`,
      [row?.product_code || expectedProduct || 'PHM', domain, ipAddr, country, JSON.stringify({ method })]
    ).catch(() => {});

    const shopName = await shopDisplayName(domain, row?.client_name || '');
    return res.json({ ok: true, verified: true, domain, shopName, autoDetected, method, recoveryToken: signRecoveryToken(domain, method) });
  } catch (err) {
    return res.status(500).json({ ok: false, verified: false, error: err.message });
  }
});

// Secure Email OTP Challenge (DB-backed, hashed, single-use, attempt-capped)
app.post('/api/saas/request-recovery-otp', otpRequestLimiter.middleware, async (req, res) => {
  try {
    const domain = normalizeTenant(req.body?.domain || '');
    const email = String(req.body?.email || '').trim().toLowerCase();
    if (!domain || !email || !email.includes('@')) {
      return res.status(400).json({ ok: false, message: GENERIC_RECOVERY_FAIL_MSG });
    }
    if (!validateResendConfig().configured) {
      console.warn(`[otp] request for ${domain}: Email OTP unavailable — ${validateResendConfig().problems.join('; ')}`);
      return res.status(503).json({ ok: false, message: 'Email OTP delivery is unavailable. Please verify using your secret Recovery Key or Cloud License Key.' });
    }
    const reqRes = await query(
      `SELECT email FROM mba_demo_requests WHERE LOWER(demo_domain) = $1 ORDER BY created_at DESC LIMIT 5`,
      [domain.toLowerCase()]
    ).catch(() => ({ rows: [] }));
    const matchedEmail = reqRes.rows.some((r) => r.email && String(r.email).trim().toLowerCase() === email);
    if (!matchedEmail) {
      // Identical neutral message to prevent email enumeration
      return res.json({ ok: true, message: 'If this email is registered to this portal, a 6-digit OTP has been sent.' });
    }
    const otp = String(crypto.randomInt(100000, 1000000));
    await query(
      `INSERT INTO saas_recovery_otps (domain, email, otp_hash, attempts, expires_at)
       VALUES ($1, $2, $3, 0, now() + interval '10 minutes')
       ON CONFLICT (domain, email) DO UPDATE SET otp_hash = EXCLUDED.otp_hash, attempts = 0, expires_at = EXCLUDED.expires_at, created_at = now()`,
      [domain, email, hashOtp(domain, email, otp)]
    );
    const mail = await sendOtpEmail({ domain, email, otp });
    if (!mail.ok) {
      await query(`DELETE FROM saas_recovery_otps WHERE domain = $1 AND email = $2`, [domain, email]).catch(() => {});
      return res.status(502).json({ ok: false, message: 'Unable to send OTP email right now. Use your Recovery Key or Cloud License Key.' });
    }
    auditLog(query, req, 'recovery_otp_sent', domain, {}).catch(() => {});
    return res.json({ ok: true, message: 'If this email is registered to this portal, a 6-digit OTP has been sent.' });
  } catch (err) {
    return res.status(500).json({ ok: false, message: 'OTP request failed' });
  }
});

app.post('/api/saas/verify-recovery-otp', recoveryLimiter.middleware, async (req, res) => {
  try {
    const domain = normalizeTenant(req.body?.domain || '');
    const email = String(req.body?.email || '').trim().toLowerCase();
    const otp = String(req.body?.otp || '').trim();
    const r = await query(
      `SELECT otp_hash, attempts, expires_at FROM saas_recovery_otps WHERE domain = $1 AND email = $2 LIMIT 1`,
      [domain, email]
    ).catch(() => ({ rows: [] }));
    const rec = r.rows[0];
    if (!rec || new Date(rec.expires_at).getTime() < Date.now()) {
      await query(`DELETE FROM saas_recovery_otps WHERE domain = $1 AND email = $2`, [domain, email]).catch(() => {});
      return res.status(403).json({ ok: false, verified: false, message: 'Invalid or expired OTP code.' });
    }
    if ((rec.attempts || 0) >= 5) {
      await query(`DELETE FROM saas_recovery_otps WHERE domain = $1 AND email = $2`, [domain, email]).catch(() => {});
      return res.status(429).json({ ok: false, verified: false, message: 'Too many invalid attempts. Please request a new OTP.' });
    }
    if (!timingSafeEqualStr(hashOtp(domain, email, otp), rec.otp_hash)) {
      await query(`UPDATE saas_recovery_otps SET attempts = attempts + 1 WHERE domain = $1 AND email = $2`, [domain, email]).catch(() => {});
      return res.status(403).json({ ok: false, verified: false, message: `Invalid or expired OTP code (${Math.max(0, 4 - (rec.attempts || 0))} attempts left).` });
    }
    await query(`DELETE FROM saas_recovery_otps WHERE domain = $1 AND email = $2`, [domain, email]).catch(() => {});
    auditLog(query, req, 'recovery_otp_verified', domain, {}).catch(() => {});
    return res.json({ ok: true, verified: true, domain, recoveryToken: signRecoveryToken(domain, 'otp'), message: 'Verification succeeded. Set your new Admin password below.' });
  } catch (err) {
    return res.status(500).json({ ok: false, verified: false, message: 'OTP verification failed' });
  }
});

app.post('/api/saas/verify-tenant-login', loginLimiter.middleware, async (req, res) => {
  try {
    let domain = rawTenantInput(req);
    const username = String(req.body?.username || '').trim().toLowerCase();
    const rawPassword = String(req.body?.password || '');
    const password = rawPassword.trim();
    const expectedProduct = String(req.body?.productCode || '').toUpperCase();
    if (!username || !password) {
      return res.status(400).json({ ok: false, authenticated: false, message: 'Username aur password lazmi hai.' });
    }
    let row = null;
    if (domain) {
      // Bare slug ("javedmirza") bhi chale: slug ya slug.<portal> dono dekho.
      const slug = domain.toLowerCase().split('.')[0];
      const r = await query(
        `SELECT id, admin_user, admin_pass_hash, owner_name, shop_name, phone, email, city, demo_domain, product_code FROM mba_demo_requests
          WHERE LOWER(demo_domain) = $1 OR LOWER(demo_domain) LIKE $2
          ORDER BY (LOWER(demo_domain) = $1) DESC, created_at DESC LIMIT 1`,
        [domain.toLowerCase(), `${slug}.%`]
      ).catch(() => ({ rows: [] }));
      row = r.rows[0] || null;
      if (row?.demo_domain) domain = expandSaasDomain(row.demo_domain, row.product_code || expectedProduct || 'PHM') || domain;
    } else {
      // Domain nahi diya: username + password se shop pehchano. Sirf tab
      // login jab EK hi shop ka password match kare; zyada match hon to
      // domain mangna lazmi hai (username har shop me 'admin' ho sakta hai).
      const r = await query(
        `SELECT id, admin_user, admin_pass_hash, owner_name, shop_name, phone, email, city, demo_domain, product_code FROM mba_demo_requests WHERE LOWER(admin_user) = $1 AND admin_pass_hash <> '' ORDER BY created_at DESC LIMIT 25`,
        [username]
      ).catch(() => ({ rows: [] }));
      const candidates = (r.rows || []).filter((c) => c.demo_domain
        && String(c.admin_user || '').trim().toLowerCase() === username
        && (!expectedProduct || isProductCodeCompatible(c.product_code || '', expectedProduct) || canonicalSaasProduct(c.product_code || '') === canonicalSaasProduct(expectedProduct)));
      const matches = [];
      const seenDomains = new Set();
      for (const c of candidates) {
        const d = normalizeTenant(c.demo_domain);
        if (seenDomains.has(d)) continue;
        seenDomains.add(d);
        if (verifyTenantSecret(d, password, c.admin_pass_hash).ok || verifyTenantSecret(d, rawPassword, c.admin_pass_hash).ok) {
          matches.push({ row: c, domain: d });
        }
      }
      if (matches.length > 1) {
        return res.json({ ok: true, authenticated: false, needsDomain: true, message: 'Is username se ek se zyada shops milti hain — Tenant (Shop Domain) me apni shop ka domain bhi likhein (masalan myshop.humraz.mbasofthub.com).' });
      }
      if (matches.length === 1) {
        row = matches[0].row;
        domain = matches[0].domain;
      } else {
        return res.json({ ok: true, authenticated: false, hasCloudAccount: false, message: 'Username ya password ghalat hai. Password bhool gaye hain to Recovery Key se reset karein, ya Tenant (Shop Domain) likh kar dobara koshish karein.' });
      }
    }
    if (!row || !row.admin_pass_hash) {
      return res.json({ ok: true, authenticated: false, hasCloudAccount: false, message: 'Ye shop/tenant nahi mila — tenant ka naam check karein (masalan myshop.humraz.mbasofthub.com).' });
    }
    const trimCheck = verifyTenantSecret(domain, password, row.admin_pass_hash);
    const rawCheck = verifyTenantSecret(domain, rawPassword, row.admin_pass_hash);
    const matched = trimCheck.ok ? trimCheck : rawCheck;
    const userOk = !row.admin_user || String(row.admin_user).trim().toLowerCase() === username;
    if (userOk && matched.ok) {
      if (matched.legacy) {
        const upgraded = hashTenantSecret(domain, password);
        query(`UPDATE mba_demo_requests SET admin_pass_hash = $1 WHERE id = $2`, [upgraded, row.id]).catch(() => {});
      }
      const tenantToken = jwt.sign(
        { purpose: 'tenant_session', domain, tenant: domain, user: row.admin_user || 'admin', role: 'admin' },
        JWT_SECRET, { expiresIn: '30d' }
      );
      auditLog(query, req, 'tenant_login_success', domain, { user: row.admin_user || 'admin' }).catch(() => {});
      return res.json({
        ok: true,
        authenticated: true,
        hasCloudAccount: true,
        tenantToken,
        token: tenantToken,
        domain,
        adminUser: row.admin_user || 'admin',
        ownerName: row.owner_name || 'Administrator',
        shopName: row.shop_name || '',
        phone: row.phone || '',
        email: row.email || '',
        city: row.city || '',
      });
    }
    auditLog(query, req, 'tenant_login_failed', domain, { username }).catch(() => {});
    return res.json({ ok: true, authenticated: false, hasCloudAccount: true, message: 'Username ya password ghalat hai. Password bhool gaye hain to Recovery Key se reset karein.' });
  } catch (err) {
    return res.status(500).json({ ok: false, authenticated: false, error: 'Login verification failed' });
  }
});

// Self-service Recovery Key rotation: a logged-in Malik who lost (or never
// saw) their Recovery Key mints a new one by proving the current tenant
// admin credentials (same check as verify-tenant-login). The new key
// invalidates every previous key for the domain; only its hash is stored
// and the value is returned ONCE here, never logged. No Master Secret.
app.post('/api/saas/rotate-recovery-key', loginLimiter.middleware, async (req, res) => {
  try {
    const domain = normalizeTenant(req.body?.domain || '');
    const username = String(req.body?.username || '').trim().toLowerCase();
    const rawPassword = String(req.body?.password || '');
    const password = rawPassword.trim();
    if (!domain || !username || !password) {
      return res.status(401).json({ ok: false, error: 'Invalid credentials.' });
    }
    const r = await query(
      `SELECT id, admin_user, admin_pass_hash, product_code FROM mba_demo_requests WHERE LOWER(demo_domain) = $1 ORDER BY created_at DESC LIMIT 1`,
      [domain.toLowerCase()]
    ).catch(() => ({ rows: [] }));
    const row = r.rows[0];
    const userOk = !!row && (!row.admin_user || String(row.admin_user).trim().toLowerCase() === username);
    const passOk = !!row?.admin_pass_hash
      && (verifyTenantSecret(domain, password, row.admin_pass_hash).ok
        || verifyTenantSecret(domain, rawPassword, row.admin_pass_hash).ok);
    if (!userOk || !passOk) {
      auditLog(query, req, 'recovery_key_rotate_failed', domain, { username }).catch(() => {});
      return res.status(401).json({ ok: false, error: 'Invalid credentials.' });
    }
    const productCode = canonicalSaasProduct(row.product_code || 'PHM');
    const recoveryKey = `MBA-REC-${productCode}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
    // Invalidate old keys everywhere verify-recovery looks, then store the
    // new hash on the latest request row.
    await query(
      `UPDATE mba_demo_requests SET recovery_key_hash = '', updated_at = now() WHERE LOWER(demo_domain) = $1 AND id <> $2`,
      [domain.toLowerCase(), row.id]
    );
    await query(
      `UPDATE mba_demo_requests SET recovery_key_hash = $1, updated_at = now() WHERE id = $2`,
      [hashTenantSecret(domain, recoveryKey), row.id]
    );
    auditLog(query, req, 'recovery_key_rotated', domain, { user: row.admin_user || 'admin' }).catch(() => {});
    return res.json({ ok: true, recoveryKey, domain, note: 'Store this key now — it is shown once and only its hash is kept.' });
  } catch (err) {
    return res.status(500).json({ ok: false, error: 'Recovery key rotation failed' });
  }
});

// Tenant token refresh: exchange a valid tenant token or the tenant's
// stored license key for a fresh 30d tenant_session JWT. Lets web clients
// keep cloud sync alive without re-entering the owner password (Restaurant
// sync 401 root cause: token was issued at login but never stored/refreshed).
app.post('/api/saas/tenant-token/refresh', loginLimiter.middleware, async (req, res) => {
  try {
    const domain = normalizeTenant(req.body?.domain || req.query?.domain || '');
    const out = await refreshTenantToken(req, domain, {
      resolveAuth: tenantAuth.resolveAuth,
      signToken: (payload) => jwt.sign(payload, JWT_SECRET, { expiresIn: '30d' }),
    });
    if (!out.ok) return res.status(out.status).json({ ok: false, error: out.error });
    auditLog(query, req, 'tenant_token_refresh', out.domain, { via: out.via }).catch(() => {});
    return res.json({ ok: true, tenantToken: out.tenantToken, token: out.tenantToken, domain: out.domain });
  } catch (err) {
    return res.status(500).json({ ok: false, error: 'Token refresh failed' });
  }
});

// ── Subscription renewal requests ───────────────────────────────────────────
// Tenant side: POST /api/saas/renew-request files a PENDING request only —
// it never extends the subscription (honest renewal: activation happens
// when the master approves after confirming payment). Master side: list +
// approve/reject under /api/saas/admin/renew-requests.
const RENEW_MONTHS = [1, 3, 6, 12];

function addMonthsUtc(date, months) {
  const d = new Date(date);
  const day = d.getUTCDate();
  d.setUTCDate(1);
  d.setUTCMonth(d.getUTCMonth() + months);
  const lastDay = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 0)).getUTCDate();
  d.setUTCDate(Math.min(day, lastDay));
  return d;
}

function mapRenewalRow(r) {
  return {
    id: r.id,
    domain: r.domain,
    productCode: r.product_code,
    months: Number(r.months),
    paymentRef: r.payment_ref || '',
    status: r.status,
    requestedBy: r.requested_by || '',
    decidedBy: r.decided_by || '',
    decidedAt: r.decided_at || null,
    newExpiresAt: r.new_expires_at || null,
    createdAt: r.created_at,
    ...(r.domain_status !== undefined ? { domainStatus: r.domain_status, domainExpiresAt: r.domain_expires_at || null, clientName: r.client_name || '' } : {}),
  };
}

app.post('/api/saas/renew-request', renewLimiter.middleware, async (req, res) => {
  try {
    const rawDomain = String(req.body?.domain || req.body?.tenant || req.query?.domain || req.headers['x-tenant-domain'] || '').trim();
    const requested = rawDomain ? normalizeTenant(rawDomain) : '';
    const auth = await tenantAuth.resolveAuth(req, requested);
    if (!auth.ok) return res.status(auth.status || 401).json({ ok: false, error: auth.error || 'Unauthorized' });
    if (auth.auth.kind === 'user') {
      return res.status(403).json({ ok: false, error: 'Forbidden: renewal requires a tenant session' });
    }
    const domain = auth.auth.domain || requested;
    if (!domain) return res.status(400).json({ ok: false, error: 'Tenant domain required' });

    const months = parseInt(req.body?.months, 10);
    if (!RENEW_MONTHS.includes(months)) {
      return res.status(400).json({ ok: false, error: 'months must be one of 1, 3, 6, 12' });
    }
    const paymentRef = String(req.body?.paymentRef || req.body?.payment_ref || '').trim().slice(0, 120);

    const domRes = await query(
      `SELECT domain, product_code, status, expires_at, client_name FROM saas_domains WHERE domain = $1 LIMIT 1`,
      [domain]
    ).catch(() => ({ rows: [] }));
    let productCode = canonicalSaasProduct(domRes.rows[0]?.product_code || req.body?.productCode || 'PHM');
    if (!domRes.rows[0]) {
      const reqRes = await query(
        `SELECT id, product_code FROM mba_demo_requests WHERE LOWER(demo_domain) = $1 ORDER BY created_at DESC LIMIT 1`,
        [domain.toLowerCase()]
      ).catch(() => ({ rows: [] }));
      if (!reqRes.rows[0]) return res.status(404).json({ ok: false, error: 'Tenant not found' });
      productCode = canonicalSaasProduct(reqRes.rows[0].product_code || productCode);
    }

    const pending = await query(
      `SELECT id, domain, months, status, created_at FROM saas_renewal_requests WHERE domain = $1 AND months = $2 AND status = 'pending' ORDER BY created_at DESC LIMIT 1`,
      [domain, months]
    ).catch(() => ({ rows: [] }));
    if (pending.rows[0]) {
      return res.json({
        ok: true, alreadyPending: true, requestId: pending.rows[0].id, status: 'pending',
        domain, months, message: 'Renewal request already pending — the owner will activate your subscription after confirming payment.',
      });
    }

    const ins = await query(
      `INSERT INTO saas_renewal_requests (domain, product_code, months, payment_ref, status, requested_by, ip_address)
       VALUES ($1, $2, $3, $4, 'pending', $5, $6) RETURNING id, domain, months, status, created_at`,
      [domain, productCode, months, paymentRef, String(auth.auth.user || auth.auth.kind || ''), clientIp(req)]
    );
    const row = ins.rows[0];
    auditLog(query, req, 'renewal_requested', domain, { requestId: row.id, months, via: auth.auth.kind }).catch(() => {});
    return res.status(201).json({
      ok: true, requestId: row.id, status: 'pending', domain, months,
      message: 'Renewal request sent — the owner will activate your subscription after confirming payment.',
    });
  } catch (err) {
    return res.status(500).json({ ok: false, error: 'Renewal request failed' });
  }
});

app.post('/api/saas/update-tenant-password', recoveryLimiter.middleware, async (req, res) => {
  try {
    const domain = normalizeTenant(req.body?.domain || '');
    // Username is OPTIONAL: several frontends (Pharmigo recovery reset)
    // send only domain+recoveryToken+newPassword. Defaulting to 'admin'
    // here silently RENAMED a custom signup username (e.g. 'principal')
    // to 'admin' on reset, so the owner's chosen username stopped
    // logging in. Keep the existing admin_user when none is sent;
    // 'admin' is only the first-provisioning fallback below.
    const requestedUsername = String(req.body?.username || '').trim().toLowerCase().slice(0, 40);
    const currentPassword = String(req.body?.currentPassword || '').trim();
    const recoveryToken = String(req.body?.recoveryToken || '').trim();
    const newPassword = String(req.body?.newPassword || '').trim().slice(0, 64);
    if (!domain || !newPassword || newPassword.length < 8) {
      return res.status(400).json({ ok: false, error: 'Domain and valid new password (min 8 chars) are required.' });
    }
    const r = await query(
      `SELECT id, admin_user, admin_pass_hash FROM mba_demo_requests WHERE LOWER(demo_domain) = $1 ORDER BY created_at DESC LIMIT 1`,
      [domain.toLowerCase()]
    ).catch(() => ({ rows: [] }));
    const row = r.rows[0];
    const tokenOk = verifyRecoveryToken(domain, recoveryToken);
    const tokenMethod = tokenOk ? recoveryTokenMethod(domain, recoveryToken) : '';
    const nextHash = hashTenantSecret(domain, newPassword);

    if (!row) {
      // First-admin provisioning: verified recovery for a registered domain
      // with no cloud account yet creates the account (no client fallback).
      if (!tokenOk) {
        return res.status(403).json({ ok: false, error: 'Verification required before resetting password.' });
      }
      const domRes = await query(`SELECT domain, client_name, product_code, status FROM saas_domains WHERE domain = $1 LIMIT 1`, [domain]).catch(() => ({ rows: [] }));
      if (domRes.rows.length === 0) {
        return res.status(403).json({ ok: false, error: 'Verification required before resetting password.' });
      }
      const dom = domRes.rows[0];
      const productCode = canonicalSaasProduct(dom.product_code || 'PHM');
      const recoveryKey = `MBA-REC-${productCode}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
      await query(
        `INSERT INTO mba_demo_requests (
           request_code, product_code, owner_name, shop_name, shop_slug, demo_domain, demo_url,
           phone, email, admin_user, admin_pass_hash, recovery_key_hash, city, country, plan_interest, notes, ip_address,
           trial_granted, trial_already_used, status
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,'','',$8,$9,$10,'','PK','Recovery Provisioned','First admin created via verified recovery',$11,false,false,'trial_active')`,
        [
          `REQ-REC-${crypto.randomBytes(3).toString('hex').toUpperCase()}`, productCode,
          dom.client_name || 'Administrator', dom.client_name || domain,
          domain.split('.')[0] || 'portal', domain, `https://${domain}/`,
          requestedUsername || 'admin', nextHash, hashTenantSecret(domain, recoveryKey), clientIp(req),
        ]
      );
      auditLog(query, req, 'tenant_admin_provisioned', domain, { method: tokenMethod }).catch(() => {});
      return res.json({ ok: true, updated: true, provisioned: true, adminUser: requestedUsername || 'admin', recoveryKey });
    }

    if (row.admin_pass_hash && !tokenOk) {
      if (!currentPassword) {
        return res.status(403).json({ ok: false, error: 'Verification required before resetting password.' });
      }
      if (!verifyTenantSecret(domain, currentPassword, row.admin_pass_hash).ok) {
        return res.status(403).json({ ok: false, error: 'Current password does not match.' });
      }
    }

    const username = requestedUsername || String(row.admin_user || 'admin').trim().toLowerCase() || 'admin';
    // Recovery keys are single-use: rotate after a recovery-key reset.
    let rotatedRecoveryKey = '';
    if (tokenMethod === 'recovery_key') {
      const prodRes = await query(`SELECT product_code FROM mba_demo_requests WHERE id = $1 LIMIT 1`, [row.id]).catch(() => ({ rows: [] }));
      const productCode = canonicalSaasProduct(prodRes.rows?.[0]?.product_code || 'PHM');
      rotatedRecoveryKey = `MBA-REC-${productCode}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
      await query(
        `UPDATE mba_demo_requests SET admin_user = $1, admin_pass_hash = $2, recovery_key_hash = $3, updated_at = now() WHERE id = $4`,
        [username, nextHash, hashTenantSecret(domain, rotatedRecoveryKey), row.id]
      );
    } else {
      await query(
        `UPDATE mba_demo_requests SET admin_user = $1, admin_pass_hash = $2, updated_at = now() WHERE id = $3`,
        [username, nextHash, row.id]
      );
    }
    auditLog(query, req, 'tenant_password_reset', domain, { method: tokenMethod || 'current_password' }).catch(() => {});
    return res.json({
      ok: true, updated: true, adminUser: username,
      ...(rotatedRecoveryKey ? { recoveryKeyRotated: true, recoveryKey: rotatedRecoveryKey } : {}),
    });
  } catch (err) {
    return res.status(500).json({ ok: false, error: 'Password update failed' });
  }
});

// 4. Master Keygen Admin: List ALL Cloud SaaS Domains
app.get('/api/saas/domains', async (req, res) => {
  if (!isMasterAuthorized(req)) {
    return res.status(401).json({ ok: false, error: 'Unauthorized: Valid Master Secret required' });
  }
  try {
    const result = await query(`SELECT * FROM saas_domains ORDER BY updated_at DESC, id DESC`);
    const domains = result.rows.map((row) => ({
      id: row.id,
      domain: row.domain,
      domainHash: computeDomainHash8(row.domain),
      clientName: row.client_name,
      productCode: row.product_code,
      planTier: row.plan_tier,
      maxBranches: row.max_branches,
      maxCounters: row.max_counters,
      licenseKey: row.license_key,
      notes: row.notes,
      lastIp: row.last_ip || '',
      lastCountry: row.last_country || 'PK',
      pingCount: Number(row.ping_count || 0),
      lastSeenAt: row.last_seen_at,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      ...evaluateSaasRow(row),
    }));
    res.json({ ok: true, domains });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 4a. Master-only cleanup of placeholder domains auto-created by the OLD
// backend for slugs that never signed up (pre-Round-7 status auto-register).
// A row is a placeholder ONLY when every guard holds: status 'unactivated',
// no license key, no demo request (no cloud account), no sync data in any
// product store, no users. Dry-run is the default; deletion needs
// { dryRun: false } explicitly. Real tenants can never match these guards.
app.post('/api/saas/admin/cleanup-placeholders', async (req, res) => {
  if (!isMasterAuthorized(req)) {
    return res.status(401).json({ ok: false, error: 'Unauthorized: Valid Master Secret required' });
  }
  const dryRun = req.body?.dryRun !== false;
  try {
    const candidates = await query(
      `SELECT d.domain, d.client_name, d.product_code, d.status, d.created_at
         FROM saas_domains d
        WHERE d.status = 'unactivated'
          AND COALESCE(NULLIF(d.license_key, ''), '') = ''
          AND NOT EXISTS (SELECT 1 FROM mba_demo_requests r WHERE LOWER(r.demo_domain) = LOWER(d.domain))
          AND NOT EXISTS (SELECT 1 FROM school_students s WHERE s.tenant_id = d.domain)
          AND NOT EXISTS (SELECT 1 FROM restaurant_orders o WHERE o.tenant_id = d.domain)
          AND NOT EXISTS (SELECT 1 FROM rice_sync_store rc WHERE rc.tenant_id = d.domain)
          AND NOT EXISTS (SELECT 1 FROM tenants t WHERE t.slug = d.domain)
          AND NOT EXISTS (SELECT 1 FROM licenses l WHERE l.license_key = d.license_key AND COALESCE(NULLIF(d.license_key, ''), '') <> '')
        ORDER BY d.created_at ASC`
    );
    const rows = candidates.rows.map((r) => ({
      domain: r.domain,
      clientName: r.client_name,
      productCode: r.product_code,
      status: r.status,
      createdAt: r.created_at,
      reasons: ['status=unactivated', 'no license key', 'no demo request / cloud account', 'no school/restaurant/rice sync data', 'no pharmacy tenant record'],
    }));
    let deleted = [];
    if (!dryRun && rows.length > 0) {
      const domains = rows.map((r) => r.domain);
      const del = await query(`DELETE FROM saas_domains WHERE domain = ANY($1::text[]) RETURNING domain`, [domains]);
      deleted = del.rows.map((r) => r.domain);
      await query(
        `INSERT INTO mba_activity_logs (product_code, event_type, domain, ip_address, country, details) VALUES ('ALL', 'placeholder_cleanup', '', $1, 'PK', $2::jsonb)`,
        [clientIp(req), JSON.stringify({ deleted })]
      ).catch(() => {});
    }
    return res.json({ ok: true, dryRun, candidateCount: rows.length, candidates: rows, deleted });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message });
  }
});

// 4a2. Master-only Recovery Key reissue (Round 13). Mints a NEW one-time
// Recovery Key for a tenant, invalidating every previous key (hashes on all
// demo-request rows for the domain are cleared except the new one). Only the
// hash is stored; the key value is returned ONCE in this response and never
// logged. Use when a tenant admin is locked out (e.g. snapshot admin with no
// password set): the owner verifies with the new key via
// /api/saas/verify-recovery, then sets a password via
// /api/saas/update-tenant-password (which rotates the key again).
app.post('/api/saas/admin/reissue-recovery-key', async (req, res) => {
  if (!isMasterAuthorized(req)) {
    return res.status(401).json({ ok: false, error: 'Unauthorized: Valid Master Secret required' });
  }
  try {
    const tenantSlug = String(req.body?.tenantSlug || req.body?.domain || '').trim().toLowerCase();
    if (!tenantSlug) {
      return res.status(400).json({ ok: false, error: 'tenantSlug is required.' });
    }
    // Accept a bare slug or a full tenant domain.
    const domRes = await query(
      `SELECT domain, client_name, product_code, status FROM saas_domains
        WHERE LOWER(domain) = $1 OR LOWER(domain) LIKE $2
        ORDER BY (LOWER(domain) = $1) DESC, updated_at DESC LIMIT 1`,
      [tenantSlug, `${tenantSlug}.%`]
    ).catch(() => ({ rows: [] }));
    const reqRes = await query(
      `SELECT id, demo_domain, product_code FROM mba_demo_requests
        WHERE LOWER(demo_domain) = $1 OR LOWER(demo_domain) LIKE $2
        ORDER BY (LOWER(demo_domain) = $1) DESC, created_at DESC LIMIT 1`,
      [tenantSlug, `${tenantSlug}.%`]
    ).catch(() => ({ rows: [] }));
    const matchedDomain = domRes.rows[0]?.domain || reqRes.rows[0]?.demo_domain || '';
    if (!matchedDomain) {
      return res.status(404).json({ ok: false, error: 'Tenant not found.' });
    }
    const domain = normalizeTenant(matchedDomain);
    const productCode = canonicalSaasProduct(domRes.rows[0]?.product_code || reqRes.rows[0]?.product_code || 'PHM');
    const recoveryKey = `MBA-REC-${productCode}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
    const recoveryKeyHash = hashTenantSecret(domain, recoveryKey);

    if (reqRes.rows[0]) {
      // Invalidate old keys everywhere verify-recovery looks (latest rows),
      // then store the new hash on the latest request row.
      await query(
        `UPDATE mba_demo_requests SET recovery_key_hash = '', updated_at = now() WHERE LOWER(demo_domain) = $1 AND id <> $2`,
        [domain.toLowerCase(), reqRes.rows[0].id]
      );
      await query(
        `UPDATE mba_demo_requests SET recovery_key_hash = $1, updated_at = now() WHERE id = $2`,
        [recoveryKeyHash, reqRes.rows[0].id]
      );
    } else {
      // Domain exists but has no cloud account row yet (e.g. sync-created
      // tenant): provision a minimal request row holding only the new key
      // hash. admin_pass_hash stays empty, so the Set Password flow
      // (verify-recovery -> update-tenant-password) creates the password.
      await query(
        `INSERT INTO mba_demo_requests (
           request_code, product_code, owner_name, shop_name, shop_slug, demo_domain, demo_url,
           phone, email, admin_user, admin_pass_hash, recovery_key_hash, city, country, plan_interest, notes, ip_address,
           trial_granted, trial_already_used, status
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,'','',$8,'',$9,'','PK','Recovery Reissue','Recovery Key reissued by admin (Round 13)',$10,false,false,'trial_active')`,
        [
          `REQ-REC-${crypto.randomBytes(3).toString('hex').toUpperCase()}`, productCode,
          domRes.rows[0]?.client_name || 'Administrator', domRes.rows[0]?.client_name || domain,
          domain.split('.')[0] || 'portal', domain, `https://${domain}/`,
          'admin', recoveryKeyHash, clientIp(req),
        ]
      );
    }

    // Audit the reissue WITHOUT the key value.
    await query(
      `INSERT INTO mba_activity_logs (product_code, event_type, domain, ip_address, country, details)
       VALUES ($1, 'recovery_key_reissued', $2, $3, 'PK', $4::jsonb)`,
      [productCode, domain, clientIp(req), JSON.stringify({ tenantSlug, reissuedAt: new Date().toISOString() })]
    ).catch(() => {});

    return res.json({ ok: true, tenantSlug: domain.split('.')[0], domain, recoveryKey, note: 'Store this key now — it is shown once and only its hash is kept.' });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message });
  }
});

// 4b. Master Keygen Admin: List ALL Per-IP 30-Day Web Trials & Manage IP Trials
// 4a3. Master-only renewal request review. Approve extends the tenant
// subscription by the requested months from max(now, current expiry) and
// marks the request approved; reject only marks it rejected. Revoked
// tenants cannot be renewed here (un-revoke via /api/saas/admin/update).
app.get('/api/saas/admin/renew-requests', async (req, res) => {
  if (!isMasterAuthorized(req)) {
    return res.status(401).json({ ok: false, error: 'Unauthorized: Valid Master Secret required' });
  }
  try {
    const status = String(req.query?.status || 'pending').toLowerCase();
    if (!['pending', 'approved', 'rejected', 'all'].includes(status)) {
      return res.status(400).json({ ok: false, error: 'status must be pending, approved, rejected or all' });
    }
    const r = await query(
      `SELECT rr.*, d.status AS domain_status, d.expires_at AS domain_expires_at, d.client_name
         FROM saas_renewal_requests rr
         LEFT JOIN saas_domains d ON d.domain = rr.domain
        WHERE ($1 = 'all' OR rr.status = $1)
        ORDER BY rr.created_at DESC
        LIMIT 200`,
      [status]
    );
    const requests = r.rows.map(mapRenewalRow);
    return res.json({ ok: true, count: requests.length, requests });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message });
  }
});

async function loadRenewalRequest(id) {
  const r = await query(`SELECT * FROM saas_renewal_requests WHERE id = $1 LIMIT 1`, [id]).catch(() => ({ rows: [] }));
  return r.rows[0] || null;
}

app.post('/api/saas/admin/renew-requests/:id/approve', async (req, res) => {
  if (!isMasterAuthorized(req)) {
    return res.status(401).json({ ok: false, error: 'Unauthorized: Valid Master Secret required' });
  }
  try {
    const id = parseInt(req.params.id, 10);
    if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ ok: false, error: 'Invalid request id' });
    const request = await loadRenewalRequest(id);
    if (!request) return res.status(404).json({ ok: false, error: 'Renewal request not found' });
    if (request.status !== 'pending') {
      return res.status(409).json({ ok: false, error: `Renewal request already ${request.status}` });
    }
    const domain = normalizeTenant(request.domain);
    const months = parseInt(request.months, 10);
    const domRes = await query(`SELECT * FROM saas_domains WHERE domain = $1 LIMIT 1`, [domain]).catch(() => ({ rows: [] }));
    const domRow = domRes.rows[0] || null;
    if (domRow?.status === 'revoked') {
      return res.status(409).json({ ok: false, error: 'Tenant is revoked — un-revoke via admin update before approving a renewal' });
    }

    const now = new Date();
    const currentExp = domRow?.expires_at ? new Date(domRow.expires_at) : null;
    const isLifetime = currentExp && currentExp.getUTCFullYear() >= 2090;
    const base = currentExp && currentExp > now ? currentExp : now;
    const newExpiry = isLifetime ? currentExp : addMonthsUtc(base, months);
    const productCode = canonicalSaasProduct(domRow?.product_code || request.product_code || 'PHM');

    const up = await query(
      `INSERT INTO saas_domains (domain, client_name, product_code, status, expires_at, notes, updated_at)
       VALUES ($1, $2, $3, 'active', $4, $5, now())
       ON CONFLICT (domain) DO UPDATE SET
         status = 'active',
         expires_at = $4,
         notes = COALESCE(NULLIF($5, ''), saas_domains.notes),
         updated_at = now()
       RETURNING *`,
      [domain, domRow?.client_name || defaultClientNameForProduct(domain, productCode), productCode, newExpiry.toISOString(), `Renewal approved (+${months} months, request #${id})`]
    );
    await query(
      `UPDATE mba_demo_requests SET trial_expires_at = $1, updated_at = now() WHERE LOWER(demo_domain) = $2`,
      [newExpiry.toISOString(), domain.toLowerCase()]
    ).catch(() => {});
    await query(
      `UPDATE saas_ip_trials SET status = 'converted', expires_at = GREATEST(expires_at, $3) WHERE domain = $1 AND product_code = $2`,
      [domain, productCode, newExpiry.toISOString()]
    ).catch(() => {});

    const upd = await query(
      `UPDATE saas_renewal_requests SET status = 'approved', decided_by = 'master', decided_at = now(), new_expires_at = $1, updated_at = now() WHERE id = $2 RETURNING *`,
      [newExpiry.toISOString(), id]
    );
    auditLog(query, req, 'renewal_approved', domain, { requestId: id, months, newExpiresAt: newExpiry.toISOString() }).catch(() => {});
    const record = up.rows[0] ? { ...up.rows[0], ...evaluateSaasRow(up.rows[0]) } : null;
    return res.json({ ok: true, request: mapRenewalRow(upd.rows[0] || { ...request, status: 'approved', new_expires_at: newExpiry.toISOString() }), record });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message });
  }
});

app.post('/api/saas/admin/renew-requests/:id/reject', async (req, res) => {
  if (!isMasterAuthorized(req)) {
    return res.status(401).json({ ok: false, error: 'Unauthorized: Valid Master Secret required' });
  }
  try {
    const id = parseInt(req.params.id, 10);
    if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ ok: false, error: 'Invalid request id' });
    const request = await loadRenewalRequest(id);
    if (!request) return res.status(404).json({ ok: false, error: 'Renewal request not found' });
    if (request.status !== 'pending') {
      return res.status(409).json({ ok: false, error: `Renewal request already ${request.status}` });
    }
    const upd = await query(
      `UPDATE saas_renewal_requests SET status = 'rejected', decided_by = 'master', decided_at = now(), updated_at = now() WHERE id = $1 RETURNING *`,
      [id]
    );
    auditLog(query, req, 'renewal_rejected', normalizeTenant(request.domain), { requestId: id, months: Number(request.months) }).catch(() => {});
    return res.json({ ok: true, request: mapRenewalRow(upd.rows[0] || { ...request, status: 'rejected' }) });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message });
  }
});

// ── Daily tenant snapshots (automatic backups) — master only ──────────────
app.get('/api/saas/admin/snapshots', async (req, res) => {
  if (!isMasterAuthorized(req)) {
    return res.status(401).json({ ok: false, error: 'Unauthorized: Valid Master Secret required' });
  }
  try {
    const store = String(req.query.store || '').trim().toLowerCase();
    const tenant = String(req.query.tenant || '').trim();
    if (store && store !== 'platform' && !SNAPSHOT_STORES[store]) {
      return res.status(400).json({ ok: false, error: `Unknown store: ${store}` });
    }
    const snapshots = await listSnapshots({ query, store, tenant, limit: req.query.limit });
    return res.json({ ok: true, snapshots, count: snapshots.length });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message });
  }
});

app.post('/api/saas/admin/snapshots/run', snapshotAdminLimiter.middleware, async (req, res) => {
  if (!isMasterAuthorized(req)) {
    return res.status(401).json({ ok: false, error: 'Unauthorized: Valid Master Secret required' });
  }
  try {
    const summary = await runDailySnapshots({ query, now: new Date(), kind: 'manual' });
    auditLog(query, req, 'snapshots_run', '', {
      date: summary.date,
      created: Object.values(summary.stores).reduce((n, s) => n + s.created, 0) + (summary.platform?.created ? 1 : 0),
      pruned: summary.pruned,
      errors: summary.errors.length,
    }).catch(() => {});
    return res.json({ ok: true, summary });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message });
  }
});

app.post('/api/saas/admin/snapshots/restore', snapshotAdminLimiter.middleware, async (req, res) => {
  if (!isMasterAuthorized(req)) {
    return res.status(401).json({ ok: false, error: 'Unauthorized: Valid Master Secret required' });
  }
  try {
    const snapshotId = parseInt(req.body?.snapshotId, 10);
    if (!Number.isInteger(snapshotId) || snapshotId <= 0) {
      return res.status(400).json({ ok: false, error: 'Valid snapshotId required' });
    }
    const out = await restoreSnapshot({ query, transact: withTransaction, snapshotId, now: new Date() });
    if (!out.ok) return res.status(404).json(out);
    auditLog(query, req, 'snapshot_restored', out.tenantId, {
      snapshotId: out.snapshotId, store: out.store, snapshotDate: out.snapshotDate,
      safetySnapshotId: out.safetySnapshotId, restoredTables: out.restoredTables, removedTables: out.removedTables,
    }).catch(() => {});
    return res.json(out);
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message });
  }
});

app.post('/api/saas/admin/ip-trial/action', async (req, res) => {
  if (!isMasterAuthorized(req)) {
    return res.status(401).json({ ok: false, error: 'Unauthorized: Valid Master Secret required' });
  }
  try {
    const { action, id, ip_address, product_code } = req.body || {};
    const whereClause = id ? `id = $1` : `ip_address = $1 AND product_code = $2`;
    const whereParams = id ? [id] : [String(ip_address || ''), canonicalSaasProduct(product_code || 'PHM')];

    if (action === 'delete') {
      await query(`DELETE FROM saas_ip_trials WHERE ${whereClause}`, whereParams);
      return res.json({ ok: true, message: 'IP trial record deleted (IP can re-try 1-month trial).' });
    }
    if (action === 'revoke') {
      await query(`UPDATE saas_ip_trials SET status = 'revoked' WHERE ${whereClause}`, whereParams);
      return res.json({ ok: true, message: 'IP trial access revoked.' });
    }
    if (action === 'extend_30d' || action === 'restore') {
      const nextExpSql = action === 'extend_30d'
        ? `GREATEST(expires_at, now()) + interval '30 days'`
        : `GREATEST(expires_at, now() + interval '30 days')`;
      await query(
        `UPDATE saas_ip_trials SET status = 'trial', expires_at = ${nextExpSql} WHERE ${whereClause}`,
        whereParams
      );
      return res.json({ ok: true, message: action === 'extend_30d' ? 'IP trial extended by +30 days.' : 'IP trial restored.' });
    }
    return res.status(400).json({ ok: false, error: 'Unsupported action' });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message });
  }
});

// Shared SaaS domain trial / license key / revocation helpers (used by /api/saas/admin/update & demo requests)
async function revokeSaasDomainRecord({ domain: rawDomain, clientName = '', productCode = 'PHM', notes = '', ipAddr = '' }) {
  const domain = expandSaasDomain(rawDomain, productCode) || normalizeTenant(rawDomain);
  const cleanProd = String(productCode || 'PHM').toUpperCase();
  const r = await query(
    `INSERT INTO saas_domains (domain, client_name, product_code, status, notes, updated_at)
     VALUES ($1, $2, $3, 'revoked', $4, now())
     ON CONFLICT (domain) DO UPDATE SET status = 'revoked', notes = COALESCE(NULLIF($4, ''), saas_domains.notes), updated_at = now()
     RETURNING *`,
    [domain, clientName || domain, cleanProd, notes || 'Revoked by MBA SoftHub']
  );
  await query(
    `INSERT INTO mba_activity_logs (product_code, event_type, domain, ip_address, details) VALUES ($1, 'saas_revoked', $2, $3, $4::jsonb)`,
    [cleanProd, domain, ipAddr, JSON.stringify({ notes })]
  ).catch(() => {});
  return { ok: true, message: `Domain "${domain}" REVOKED across all devices!`, domain: r.rows[0] };
}

async function approveSaasDomainTrial({ domain: rawDomain, clientName = '', productCode = 'PHM', branches = 50, counters = 20, notes = '', ipAddr = '' }) {
  const domain = expandSaasDomain(rawDomain, productCode) || normalizeTenant(rawDomain);
  const cleanProd = String(productCode || 'PHM').toUpperCase();
  const expDate = new Date(Date.now() + 30 * 86400 * 1000);
  const br = parseInt(branches, 10) || 50;
  const ct = parseInt(counters, 10) || 20;
  const r = await query(
    `INSERT INTO saas_domains (domain, client_name, product_code, status, plan_tier, max_branches, max_counters, expires_at, notes, updated_at)
     VALUES ($1, $2, $3, 'trial', 'partner_enterprise', $4, $5, $6, $7, now())
      ON CONFLICT (domain) DO UPDATE SET
        client_name = COALESCE(NULLIF($2, ''), saas_domains.client_name),
        product_code = $3,
        status = 'trial',
        max_branches = $4,
        max_counters = $5,
        expires_at = CASE WHEN saas_domains.status IN ('trial','active') AND saas_domains.expires_at > now() THEN saas_domains.expires_at ELSE $6 END,
        notes = COALESCE(NULLIF($7, ''), saas_domains.notes),
        updated_at = now()
     RETURNING *`,
    [domain, clientName || defaultClientNameForProduct(domain, cleanProd), cleanProd, br, ct, expDate.toISOString(), notes || '1-Month (30d) Trial approved by Admin']
  );
  await query(
    `INSERT INTO mba_activity_logs (product_code, event_type, domain, ip_address, details) VALUES ($1, 'saas_trial_approved', $2, $3, $4::jsonb)`,
    [cleanProd, domain, ipAddr, JSON.stringify({ days: 30 })]
  ).catch(() => {});
  const row = r.rows[0];
  // Humraz Rice: a freshly approved tenant starts with default katoti
  // rates + one Gudam (ON CONFLICT DO NOTHING — never clobbers live data).
  if (canonicalSaasProduct(cleanProd) === 'RICE') {
    await seedRiceTenantDefaults(query, domain, clientName || row?.client_name || '').catch(() => {});
  }
  return {
    ok: true,
    message: `Domain "${domain}" approved for 1-Month (30-Day) Free SaaS Trial!`,
    record: { ...row, ...evaluateSaasRow(row) },
  };
}

async function issueSaasDomainKey({
  domain: rawDomain,
  clientName = '',
  productCode = 'PHM',
  durationMonths = 12,
  customExpiry = '',
  anyCloud = false,
  branches = 50,
  counters = 20,
  amountUsd = 0,
  amountPkr = 0,
  paymentMethod = 'JazzCash',
  notes = '',
  ipAddr = '',
}) {
  const domain = expandSaasDomain(rawDomain, productCode) || normalizeTenant(rawDomain);
  const cleanProd = String(productCode || 'PHM').toUpperCase();
  let expHex = 'FFFF';
  let expiresAt = new Date('2099-12-31T23:59:59Z');
  if (String(durationMonths) !== '999' && customExpiry !== 'lifetime') {
    if (customExpiry) {
      expiresAt = new Date(`${customExpiry}T23:59:59Z`);
    } else {
      expiresAt = new Date();
      expiresAt.setMonth(expiresAt.getMonth() + (parseInt(durationMonths, 10) || 12));
    }
    const expEpoch = Math.floor(expiresAt.getTime() / (1000 * 86400));
    expHex = (expEpoch & 0xffff).toString(16).toUpperCase().padStart(4, '0');
  }

  const br = parseInt(branches, 10) || 50;
  const ct = parseInt(counters, 10) || 20;
  const limitsHex = (((br & 0xff) << 8) | (ct & 0xff)).toString(16).toUpperCase().padStart(4, '0');
  const domainHash8 = anyCloud ? 'ANYCLOUD' : computeDomainHash8(domain);
  const sig = computeSaasSignature(cleanProd, expHex, limitsHex, domainHash8);
  const licenseKey = `MBA-SAAS-${cleanProd}-${expHex}-${limitsHex}-${domainHash8}-${sig}`;
  const planTier = br > 1 ? 'partner_enterprise' : (ct > 1 ? 'single_shop_cloud' : 'starter');
  const finalClient = clientName || defaultClientNameForProduct(domain, cleanProd);

  const r = await query(
    `INSERT INTO saas_domains (domain, client_name, product_code, status, license_key, plan_tier, max_branches, max_counters, expires_at, notes, updated_at)
     VALUES ($1, $2, $3, 'active', $4, $5, $6, $7, $8, $9, now())
     ON CONFLICT (domain) DO UPDATE SET
       client_name = COALESCE(NULLIF($2, ''), saas_domains.client_name),
       product_code = $3,
       status = 'active',
       license_key = $4,
       plan_tier = $5,
       max_branches = $6,
       max_counters = $7,
       expires_at = $8,
       notes = COALESCE(NULLIF($9, ''), saas_domains.notes),
       updated_at = now()
     RETURNING *`,
    [domain, finalClient, cleanProd, licenseKey, planTier, br, ct, expiresAt.toISOString(), notes]
  );

  if (Number(amountUsd) > 0 || Number(amountPkr) > 0) {
    await query(
      `INSERT INTO mba_payments (product_code, customer_name, license_key, amount_usd, amount_pkr, payment_method, status, notes)
       VALUES ($1, $2, $3, $4, $5, $6, 'paid', $7)`,
      [cleanProd, finalClient, licenseKey, Number(amountUsd) || 0, Number(amountPkr) || 0, String(paymentMethod || 'JazzCash'), `SaaS Domain: ${domain}${notes ? ' · ' + notes : ''}`]
    ).catch(() => {});
  }

  await query(
    `UPDATE saas_ip_trials SET status = 'converted', expires_at = GREATEST(expires_at, $3) WHERE domain = $1 AND product_code = $2`,
    [domain, canonicalSaasProduct(cleanProd), expiresAt.toISOString()]
  ).catch(() => {});

  await query(
    `INSERT INTO mba_activity_logs (product_code, event_type, domain, ip_address, details) VALUES ($1, 'saas_approved', $2, $3, $4::jsonb)`,
    [cleanProd, domain, ipAddr, JSON.stringify({ licenseKey, durationMonths })]
  ).catch(() => {});

  const row = r.rows[0];
  return {
    ok: true,
    message: `Domain "${domain}" is now ACTIVE! Key: ${licenseKey}`,
    licenseKey,
    domainHash: domainHash8,
    record: { ...row, ...evaluateSaasRow(row) },
  };
}

// 5. Master Keygen Admin: Approve / Trial / Activate / Extend / Revoke / Delete Any Cloud SaaS Domain
app.post('/api/saas/admin/update', async (req, res) => {
  if (!isMasterAuthorized(req)) {
    return res.status(401).json({ ok: false, error: 'Unauthorized: Valid Master Secret required' });
  }
  try {
    const {
      action,
      domain: rawDomain,
      clientName,
      productCode = 'PHM',
      durationMonths = 12,
      customExpiry,
      anyCloud = false,
      branches = 50,
      counters = 20,
      amountUsd = 0,
      amountPkr = 0,
      paymentMethod = 'JazzCash',
      notes = '',
    } = req.body || {};
    const domain = expandSaasDomain(rawDomain, productCode);
    if (!domain) return res.status(400).json({ ok: false, error: 'domain is required' });
    // Purana bare-slug tenant (masalan "javedmirza" bina suffix save ho
    // gaya tha) usi record ko poore domain par migrate karo — dobara
    // banana na pare, key/data wahi rahe.
    const bareSlug = String(rawDomain || '').trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
    if (bareSlug && !bareSlug.includes('.') && bareSlug !== domain) {
      await query(`UPDATE saas_domains SET domain = $2, updated_at = now() WHERE LOWER(domain) = $1
                     AND NOT EXISTS (SELECT 1 FROM saas_domains WHERE LOWER(domain) = $2)`, [bareSlug, domain]).catch(() => {});
      await query(`UPDATE mba_demo_requests SET demo_domain = $2 WHERE LOWER(demo_domain) = $1`, [bareSlug, domain]).catch(() => {});
      await query(`UPDATE ghar_sync_store SET tenant_id = $2 WHERE LOWER(tenant_id) = $1`, [bareSlug, domain]).catch(() => {});
    }
    // Cloud login (username/password) — admin dialog se set ho to tenant
    // login record banao/update karo, warna verify-tenant-login kabhi
    // kaam nahi karta (GHAR private hai, public signup se user banta hi
    // nahi tha — 2026-12-29 defect).
    const cloudUser = String(req.body?.adminUsername || '').trim().toLowerCase().slice(0, 40);
    const cloudPass = String(req.body?.adminPassword || '');
    if (cloudPass && cloudPass.length < 8) {
      return res.status(400).json({ ok: false, error: 'Cloud password kam az kam 8 characters ka rakhein.' });
    }
    const ensureCloudLogin = async () => {
      if (!cloudUser || !cloudPass) return false;
      const hash = hashTenantSecret(domain, cloudPass.trim());
      const upd = await query(
        `UPDATE mba_demo_requests SET admin_user = $2, admin_pass_hash = $3, product_code = $4, status = 'approved', updated_at = now()
          WHERE id = (SELECT id FROM mba_demo_requests WHERE LOWER(demo_domain) = $1 ORDER BY created_at DESC LIMIT 1)
          RETURNING id`,
        [domain, cloudUser, hash, canonicalSaasProduct(productCode)]
      ).catch(() => ({ rows: [] }));
      if (!upd.rows.length) {
        await query(
          `INSERT INTO mba_demo_requests (request_code, product_code, owner_name, shop_name, shop_slug, demo_domain, demo_url, admin_user, admin_pass_hash, status)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'approved')`,
          [`REQ-${canonicalSaasProduct(productCode)}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
           canonicalSaasProduct(productCode), clientName || '', clientName || defaultClientNameForProduct(domain, productCode),
           domain.split('.')[0], domain, `https://${domain}`, cloudUser, hash]
        ).catch(() => {});
      }
      return true;
    };
    const ipAddr = String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || req.ip || '').split(',')[0].trim().slice(0, 64);

    if (action === 'revoke') {
      return res.json(await revokeSaasDomainRecord({ domain, clientName, productCode, notes, ipAddr }));
    }

    if (action === 'delete') {
      await query(`DELETE FROM saas_domains WHERE domain = $1`, [domain]);
      return res.json({ ok: true, message: `Domain record "${domain}" removed from registry.` });
    }

    if (action === 'approve_trial') {
      const out = await approveSaasDomainTrial({ domain, clientName, productCode, branches, counters, notes, ipAddr });
      out.cloudLoginSet = await ensureCloudLogin();
      out.portalUrl = `https://${domain}`;
      return res.json(out);
    }

    const issued = await issueSaasDomainKey({
      domain,
      clientName,
      productCode,
      durationMonths,
      customExpiry,
      anyCloud,
      branches,
      counters,
      amountUsd,
      amountPkr,
      paymentMethod,
      notes,
      ipAddr,
    });
    issued.cloudLoginSet = await ensureCloudLogin();
    issued.portalUrl = `https://${domain}`;
    return res.json(issued);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});


// Numeric tenant for legacy CRUD APIs: always from the verified user token.
function crudTenantId(req) {
  if (req.auth?.kind === 'master') return Number(req.body?.tenant_id) || 1;
  return req.auth?.tenantNumericId;
}

// ─────────────────────────────────────────────────────────────
// 4. PRODUCTS & MEDICINE CATALOG (INVENTORY)
// ─────────────────────────────────────────────────────────────
app.get('/api/products', authenticateToken, async (req, res) => {
  try {
    const { q, category, is_narcotic, low_stock } = req.query;
    let sql = `
      SELECT p.*, 
        COALESCE(
          json_agg(
            json_build_object(
              'id', b.id,
              'batch_number', b.batch_number,
              'expiry_date', b.expiry_date,
              'qty', b.qty,
              'purchase_price', b.purchase_price
            )
          ) FILTER (WHERE b.id IS NOT NULL), '[]'
        ) as batches
      FROM products p
      LEFT JOIN batches b ON p.id = b.product_id
      WHERE p.is_active = true AND p.tenant_id = $1
    `;
    const params = [crudTenantId(req)];

    if (q) {
      params.push(`%${q}%`);
      sql += ` AND (p.name ILIKE $${params.length} OR p.generic_name ILIKE $${params.length} OR p.manufacturer ILIKE $${params.length})`;
    }
    if (category) {
      params.push(category);
      sql += ` AND p.category = $${params.length}`;
    }
    if (is_narcotic === 'true') {
      sql += ` AND p.is_narcotic = true`;
    }
    if (low_stock === 'true') {
      sql += ` AND p.stock_qty <= p.min_stock`;
    }

    sql += ` GROUP BY p.id ORDER BY p.name ASC`;
    const result = await query(sql, params);
    res.json({ ok: true, count: result.rows.length, products: result.rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/products', authenticateToken, async (req, res) => {
  try {
    const {
      name, generic_name, manufacturer, category, unit,
      purchase_price, sale_price, stock_qty, min_stock, is_narcotic,
      initial_batch, expiry_date
    } = req.body;
    const tenant_id = crudTenantId(req);

    if (!name) return res.status(400).json({ error: 'Product name is required' });

    const prodRes = await query(`
      INSERT INTO products (
        tenant_id, name, generic_name, manufacturer, category, unit,
        purchase_price, sale_price, stock_qty, min_stock, is_narcotic, is_active
      )
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, true)
      RETURNING *
    `, [
      tenant_id, name, generic_name || null, manufacturer || null,
      category || 'medicine', unit || 'strip', Number(purchase_price) || 0,
      Number(sale_price) || 0, Number(stock_qty) || 0, Number(min_stock) || 10,
      Boolean(is_narcotic)
    ]);
    const product = prodRes.rows[0];

    // If initial batch provided
    if (initial_batch) {
      await query(`
        INSERT INTO batches (tenant_id, product_id, batch_number, expiry_date, qty, purchase_price)
        VALUES ($1, $2, $3, $4, $5, $6)
      `, [
        tenant_id, product.id, initial_batch, expiry_date || null,
        Number(stock_qty) || 0, Number(purchase_price) || 0
      ]);
    }

    res.status(201).json({ ok: true, product });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/products/:id', authenticateToken, async (req, res) => {
  try {
    const { id } = req.params;
    const {
      name, generic_name, manufacturer, category, unit,
      purchase_price, sale_price, min_stock, is_narcotic, is_active
    } = req.body;

    const result = await query(`
      UPDATE products
      SET name = COALESCE($1, name),
          generic_name = COALESCE($2, generic_name),
          manufacturer = COALESCE($3, manufacturer),
          category = COALESCE($4, category),
          unit = COALESCE($5, unit),
          purchase_price = COALESCE($6, purchase_price),
          sale_price = COALESCE($7, sale_price),
          min_stock = COALESCE($8, min_stock),
          is_narcotic = COALESCE($9, is_narcotic),
          is_active = COALESCE($10, is_active)
      WHERE id = $11 AND tenant_id = $12
      RETURNING *
    `, [
      name, generic_name, manufacturer, category, unit,
      purchase_price, sale_price, min_stock, is_narcotic, is_active, id, crudTenantId(req)
    ]);

    if (result.rows.length === 0) return res.status(404).json({ error: 'Product not found' });
    res.json({ ok: true, product: result.rows[0] });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─────────────────────────────────────────────────────────────
// 5. BATCHES & EXPIRY RADAR (FEFO COMPLIANCE)
// ─────────────────────────────────────────────────────────────
app.get('/api/batches', authenticateToken, async (req, res) => {
  try {
    const { status } = req.query; // 'expiring' | 'expired'
    let sql = `
      SELECT b.*, p.name as product_name, p.generic_name, p.unit, p.sale_price
      FROM batches b
      JOIN products p ON b.product_id = p.id
      WHERE b.qty > 0 AND b.tenant_id = $1
    `;
    const batchParams = [crudTenantId(req)];

    if (status === 'expiring') {
      sql += ` AND b.expiry_date BETWEEN CURRENT_DATE AND (CURRENT_DATE + interval '90 days')`;
    } else if (status === 'expired') {
      sql += ` AND b.expiry_date < CURRENT_DATE`;
    }

    sql += ` ORDER BY b.expiry_date ASC`;
    const result = await query(sql, batchParams);
    res.json({ ok: true, count: result.rows.length, batches: result.rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/batches', authenticateToken, async (req, res) => {
  try {
    const { product_id, batch_number, expiry_date, qty, purchase_price } = req.body;
    const tenant_id = crudTenantId(req);
    if (!product_id || !batch_number) {
      return res.status(400).json({ error: 'product_id and batch_number are required' });
    }
    const own = await query(`SELECT id FROM products WHERE id = $1 AND tenant_id = $2 LIMIT 1`, [product_id, tenant_id]);
    if (own.rows.length === 0) return res.status(404).json({ error: 'Product not found' });

    const bRes = await query(`
      INSERT INTO batches (tenant_id, product_id, batch_number, expiry_date, qty, purchase_price)
      VALUES ($1, $2, $3, $4, $5, $6)
      RETURNING *
    `, [tenant_id, product_id, batch_number, expiry_date, Number(qty) || 0, Number(purchase_price) || 0]);

    // Update product stock_qty
    await query(`
      UPDATE products
      SET stock_qty = (SELECT COALESCE(SUM(qty), 0) FROM batches WHERE product_id = $1 AND tenant_id = $2)
      WHERE id = $1 AND tenant_id = $2
    `, [product_id, tenant_id]);

    res.status(201).json({ ok: true, batch: bRes.rows[0] });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─────────────────────────────────────────────────────────────
// 6. CUSTOMERS & SUPPLIERS (KHATA LEDGER)
// ─────────────────────────────────────────────────────────────
app.get('/api/customers', authenticateToken, async (req, res) => {
  try {
    const result = await query(`SELECT * FROM customers WHERE is_active = true AND tenant_id = $1 ORDER BY name ASC`, [crudTenantId(req)]);
    res.json({ ok: true, count: result.rows.length, customers: result.rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/customers', authenticateToken, async (req, res) => {
  try {
    const { name, phone, address, credit_limit = 0, balance = 0 } = req.body;
    const tenant_id = crudTenantId(req);
    if (!name) return res.status(400).json({ error: 'Customer name is required' });

    const result = await query(`
      INSERT INTO customers (tenant_id, name, phone, address, credit_limit, balance)
      VALUES ($1, $2, $3, $4, $5, $6)
      RETURNING *
    `, [tenant_id, name, phone || null, address || null, Number(credit_limit) || 0, Number(balance) || 0]);

    res.status(201).json({ ok: true, customer: result.rows[0] });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/suppliers', authenticateToken, async (req, res) => {
  try {
    const result = await query(`SELECT * FROM suppliers WHERE is_active = true AND tenant_id = $1 ORDER BY name ASC`, [crudTenantId(req)]);
    res.json({ ok: true, count: result.rows.length, suppliers: result.rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/suppliers', authenticateToken, async (req, res) => {
  try {
    const { name, phone, address, balance = 0 } = req.body;
    const tenant_id = crudTenantId(req);
    if (!name) return res.status(400).json({ error: 'Supplier name is required' });

    const result = await query(`
      INSERT INTO suppliers (tenant_id, name, phone, address, balance)
      VALUES ($1, $2, $3, $4, $5)
      RETURNING *
    `, [tenant_id, name, phone || null, address || null, Number(balance) || 0]);

    res.status(201).json({ ok: true, supplier: result.rows[0] });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─────────────────────────────────────────────────────────────
// 7. SALES & POS CHECKOUT (ATOMIC TRANSACTION & FEFO DEDUCTION)
// ─────────────────────────────────────────────────────────────
app.get('/api/sales', authenticateToken, async (req, res) => {
  try {
    const { limit = 50, offset = 0 } = req.query;
    const result = await query(`
      SELECT s.*, c.name as customer_name, c.phone as customer_phone
      FROM sales s
      LEFT JOIN customers c ON s.customer_id = c.id
      WHERE s.tenant_id = $3
      ORDER BY s.created_at DESC
      LIMIT $1 OFFSET $2
    `, [Number(limit), Number(offset), crudTenantId(req)]);
    res.json({ ok: true, sales: result.rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/sales/:id', authenticateToken, async (req, res) => {
  try {
    const { id } = req.params;
    const sRes = await query(`
      SELECT s.*, c.name as customer_name, c.phone as customer_phone
      FROM sales s
      LEFT JOIN customers c ON s.customer_id = c.id
      WHERE s.id = $1 AND s.tenant_id = $2
    `, [id, crudTenantId(req)]);

    if (sRes.rows.length === 0) return res.status(404).json({ error: 'Sale invoice not found' });
    const sale = sRes.rows[0];

    const itemsRes = await query(`
      SELECT si.*, p.name as product_name, p.generic_name, b.batch_number, b.expiry_date
      FROM sale_items si
      LEFT JOIN products p ON si.product_id = p.id
      LEFT JOIN batches b ON si.batch_id = b.id
      WHERE si.sale_id = $1
    `, [id]);

    res.json({ ok: true, sale: { ...sale, items: itemsRes.rows } });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/sales', authenticateToken, async (req, res) => {
  try {
    const {
      customer_id, items = [], subtotal = 0, discount = 0, total = 0,
      paid = 0, change_due = 0, payment_method = 'cash', narration,
      patient_name, doctor_name, prescription_no
    } = req.body;
    const tenant_id = crudTenantId(req);

    if (!items || items.length === 0) {
      return res.status(400).json({ error: 'Cannot complete sale with zero items' });
    }

    const invNum = `INV-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${Math.floor(1000 + Math.random() * 9000)}`;

    // Create Sale Header
    const saleRes = await query(`
      INSERT INTO sales (
        tenant_id, invoice_no, customer_id, subtotal, discount, total, paid,
        change_due, payment_method, narration
      )
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
      RETURNING *
    `, [
      tenant_id, invNum, customer_id || null, Number(subtotal), Number(discount),
      Number(total), Number(paid), Number(change_due), payment_method, narration || null
    ]);
    const sale = saleRes.rows[0];

    // Process each item and deduct inventory
    for (const item of items) {
      const qNum = Number(item.qty) || 1;
      const uPrice = Number(item.unit_price) || 0;
      const iTotal = Number(item.total) || qNum * uPrice;

      // Insert sale item
      await query(`
        INSERT INTO sale_items (sale_id, product_id, batch_id, qty, unit_price, discount, total)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
      `, [sale.id, item.product_id, item.batch_id || null, qNum, uPrice, Number(item.discount) || 0, iTotal]);

      // Deduct from batch
      if (item.batch_id) {
        await query(`
          UPDATE batches
          SET qty = GREATEST(0, qty - $1)
          WHERE id = $2 AND tenant_id = $3
        `, [qNum, item.batch_id, tenant_id]);
      }

      // Deduct from overall product stock
      if (item.product_id) {
        await query(`
          UPDATE products
          SET stock_qty = GREATEST(0, stock_qty - $1)
          WHERE id = $2 AND tenant_id = $3
        `, [qNum, item.product_id, tenant_id]);
      }

      // If item is controlled narcotic drug, register in DRAP log
      if (item.is_narcotic || patient_name || doctor_name) {
        await query(`
          INSERT INTO narcotic_register (
            tenant_id, product_id, patient_name, doctor_name, prescription_no, qty_dispensed
          )
          VALUES ($1, $2, $3, $4, $5, $6)
        `, [
          tenant_id, item.product_id, patient_name || 'Walk-in Patient',
          doctor_name || 'Registered Practitioner', prescription_no || invNum, qNum
        ]);
      }
    }

    // Update customer balance if credit/udhar sale
    if (payment_method === 'credit' && customer_id && total > paid) {
      const unpaid = total - paid;
      await query(`UPDATE customers SET balance = balance + $1 WHERE id = $2 AND tenant_id = $3`, [unpaid, customer_id, tenant_id]);
    }

    res.status(201).json({ ok: true, sale, invoice_no: invNum });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─────────────────────────────────────────────────────────────
// 8. PURCHASES & STOCK PROCUREMENT
// ─────────────────────────────────────────────────────────────
app.get('/api/purchases', authenticateToken, async (req, res) => {
  try {
    const result = await query(`
      SELECT p.*, s.name as supplier_name, s.phone as supplier_phone
      FROM purchases p
      LEFT JOIN suppliers s ON p.supplier_id = s.id
      WHERE p.tenant_id = $1
      ORDER BY p.created_at DESC
    `, [crudTenantId(req)]);
    res.json({ ok: true, purchases: result.rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/purchases', authenticateToken, async (req, res) => {
  try {
    const {
      supplier_id, items = [], subtotal = 0, discount = 0, total = 0,
      paid = 0, status = 'received', narration
    } = req.body;
    const tenant_id = crudTenantId(req);

    const poNum = `PO-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${Math.floor(1000 + Math.random() * 9000)}`;

    const pRes = await query(`
      INSERT INTO purchases (
        tenant_id, po_number, supplier_id, subtotal, discount, total, paid, status, narration
      )
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
      RETURNING *
    `, [tenant_id, poNum, supplier_id || null, Number(subtotal), Number(discount), Number(total), Number(paid), status, narration || null]);
    const purchase = pRes.rows[0];

    for (const item of items) {
      const qNum = Number(item.qty) || 1;
      const uPrice = Number(item.unit_price) || 0;
      const sPrice = Number(item.sale_price) || 0;
      const iTotal = Number(item.total) || qNum * uPrice;

      await query(`
        INSERT INTO purchase_items (
          purchase_id, product_id, batch_number, expiry_date, qty, unit_price, sale_price, total
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
      `, [purchase.id, item.product_id, item.batch_number || null, item.expiry_date || null, qNum, uPrice, sPrice, iTotal]);

      // If received, create or update batch and increment stock
      if (status === 'received' && item.product_id) {
        if (item.batch_number) {
          await query(`
            INSERT INTO batches (tenant_id, product_id, batch_number, expiry_date, qty, purchase_price)
            VALUES ($1, $2, $3, $4, $5, $6)
            ON CONFLICT DO NOTHING
          `, [tenant_id, item.product_id, item.batch_number, item.expiry_date || null, qNum, uPrice]);
        }

        await query(`
          UPDATE products
          SET stock_qty = stock_qty + $1,
              purchase_price = CASE WHEN $2 > 0 THEN $2 ELSE purchase_price END,
              sale_price = CASE WHEN $3 > 0 THEN $3 ELSE sale_price END
          WHERE id = $4 AND tenant_id = $5
        `, [qNum, uPrice, sPrice, item.product_id, tenant_id]);
      }
    }

    // Update supplier balance if unpaid
    if (supplier_id && total > paid) {
      const unpaid = total - paid;
      await query(`UPDATE suppliers SET balance = balance + $1 WHERE id = $2 AND tenant_id = $3`, [unpaid, supplier_id, tenant_id]);
    }

    res.status(201).json({ ok: true, purchase, po_number: poNum });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─────────────────────────────────────────────────────────────
// 9. EXPENSES & NARCOTICS REGISTER
// ─────────────────────────────────────────────────────────────
app.get('/api/expenses', authenticateToken, async (req, res) => {
  try {
    const result = await query(`SELECT * FROM expenses WHERE tenant_id = $1 ORDER BY created_at DESC`, [crudTenantId(req)]);
    res.json({ ok: true, expenses: result.rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/expenses', authenticateToken, async (req, res) => {
  try {
    const { category, amount, description } = req.body;
    const tenant_id = crudTenantId(req);
    if (!amount) return res.status(400).json({ error: 'Expense amount required' });

    const result = await query(`
      INSERT INTO expenses (tenant_id, category, amount, description)
      VALUES ($1, $2, $3, $4)
      RETURNING *
    `, [tenant_id, category || 'general', Number(amount), description || null]);

    res.status(201).json({ ok: true, expense: result.rows[0] });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/narcotics', authenticateToken, async (req, res) => {
  try {
    const result = await query(`
      SELECT nr.*, p.name as product_name, p.generic_name
      FROM narcotic_register nr
      LEFT JOIN products p ON nr.product_id = p.id
      WHERE nr.tenant_id = $1
      ORDER BY nr.dispensed_at DESC
    `, [crudTenantId(req)]);
    res.json({ ok: true, records: result.rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─────────────────────────────────────────────────────────────
// 10. CANONICAL HOST SYNC (Multi-Tenant Isolated Web & Desktop Integration)
// ─────────────────────────────────────────────────────────────
app.get('/api/db/sync', requireTenant(), async (req, res) => {
  try {
    const tenantId = req.tenantDomain;
    const storeRows = await query(
      `SELECT table_key, data FROM pharmigo_sync_store WHERE tenant_id = $1`,
      [tenantId]
    ).catch(() => ({ rows: [] }));

    let resultData = {};

    // Legacy fallback ONLY for default primary tenant if pharmigo_sync_store is completely empty
    if (tenantId === 'pharmigo.mbasofthub.com' && (!storeRows.rows || storeRows.rows.length === 0)) {
      const [prods, batches, custs, supps, sales, exps] = await Promise.all([
        query(`SELECT * FROM products WHERE is_active = true`).catch(() => ({ rows: [] })),
        query(`SELECT * FROM batches WHERE qty > 0`).catch(() => ({ rows: [] })),
        query(`SELECT * FROM customers WHERE is_active = true`).catch(() => ({ rows: [] })),
        query(`SELECT * FROM suppliers WHERE is_active = true`).catch(() => ({ rows: [] })),
        query(`SELECT * FROM sales ORDER BY id DESC LIMIT 500`).catch(() => ({ rows: [] })),
        query(`SELECT * FROM expenses ORDER BY id DESC LIMIT 200`).catch(() => ({ rows: [] })),
      ]);
      if (prods.rows.length || sales.rows.length) {
        resultData = {
          pharmigo_products: prods.rows,
          pharmigo_batches: batches.rows,
          pharmigo_customers: custs.rows,
          pharmigo_suppliers: supps.rows,
          pharmigo_sales: sales.rows,
          pharmigo_expenses: exps.rows,
        };
      }
    }

    if (storeRows && storeRows.rows) {
      for (const row of storeRows.rows) {
        if (row.table_key && row.data !== undefined) {
          resultData[row.table_key] = stripCredentials(row.data);
        }
      }
    }

    res.json({
      ok: true,
      tenant: tenantId,
      data: resultData,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/db/sync', requireTenant(), async (req, res) => {
  try {
    const tenantId = req.tenantDomain;
    const dump = stripCredentials(req.body || {});
    const entries = Object.entries(dump);
    for (const [table, data] of entries) {
      if (data !== undefined && data !== null && table !== 'tenant') {
        try {
          await query(`
            INSERT INTO pharmigo_sync_store (tenant_id, table_key, data, updated_at)
            VALUES ($1, $2, $3, now())
            ON CONFLICT (tenant_id, table_key) DO UPDATE SET data = EXCLUDED.data, updated_at = now()
          `, [tenantId, table, JSON.stringify(data)]);
        } catch (e) {
          console.error(`Failed to bulk sync table ${table} for ${tenantId}:`, e);
        }
      }
    }
    res.json({ ok: true, tenant: tenantId, count: entries.length });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/db/update', requireTenant(), async (req, res) => {
  try {
    const tenantId = req.tenantDomain;
    const { table, senderId } = req.body;
    const data = req.body.data === null ? null : stripCredentials(req.body.data);
    if (!table) {
      return res.status(400).json({ error: 'table is required' });
    }

    // Persist to PostgreSQL pharmigo_sync_store strictly isolated by tenant_id
    try {
      if (data === null) {
        await query(`DELETE FROM pharmigo_sync_store WHERE tenant_id = $1 AND table_key = $2`, [tenantId, table]);
      } else {
        await query(`
          INSERT INTO pharmigo_sync_store (tenant_id, table_key, data, updated_at)
          VALUES ($1, $2, $3, now())
          ON CONFLICT (tenant_id, table_key) DO UPDATE SET data = EXCLUDED.data, updated_at = now()
        `, [tenantId, table, JSON.stringify(data)]);
      }
    } catch (dbErr) {
      console.error(`Failed to persist to pharmigo_sync_store (${tenantId}):`, dbErr);
    }

    currentSequence++;

    const syncEvt = {
      id: `evt_db_${Date.now()}_${Math.random().toString(36).substring(2, 6)}`,
      seq: currentSequence,
      tenantId,
      type: 'db_table_updated',
      payload: { table, data },
      senderId: senderId || 'server',
      timestamp: Date.now(),
    };

    syncEventsHistory.push(syncEvt);
    if (syncEventsHistory.length > MAX_HISTORY) syncEventsHistory.shift();

    // Broadcast SSE ONLY to connected clients belonging to the same tenant!
    const sseMsg = `data: ${JSON.stringify(syncEvt)}\n\n`;
    for (const c of sseClients) {
      try {
        if (c.tenantId === tenantId) {
          c.res.write(sseMsg);
        }
      } catch { sseClients.delete(c); }
    }

    auditLog(query, req, 'db_table_updated', tenantId, { table }).catch(() => {});
    res.json({ ok: true, tenant: tenantId, seq: currentSequence });
  } catch (err) {
    res.status(500).json({ error: 'Sync update failed' });
  }
});

// ─────────────────────────────────────────────────────────────
// 11. LAN WI-FI & TENANT CLOUD SYNC ENGINE (SSE STREAM & BROADCAST)
// ─────────────────────────────────────────────────────────────
app.get('/api/lan-sync/events', requireTenant(), (req, res) => {
  const tenantId = req.tenantDomain;
  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache, no-transform',
    'Connection': 'keep-alive',
    'Access-Control-Allow-Origin': '*',
  });

  res.write(`data: ${JSON.stringify({ type: 'connected', tenantId, seq: currentSequence, timestamp: Date.now() })}\n\n`);
  const clientObj = { res, tenantId };
  sseClients.add(clientObj);

  const ping = setInterval(() => {
    try {
      if (res.writableEnded || res.destroyed) {
        clearInterval(ping);
        sseClients.delete(clientObj);
      } else {
        res.write(': keepalive\n\n');
      }
    } catch {
      clearInterval(ping);
      sseClients.delete(clientObj);
    }
  }, 12000);

  req.on('close', () => {
    clearInterval(ping);
    sseClients.delete(clientObj);
  });
});

app.post('/api/lan-sync/broadcast', requireTenant(), (req, res) => {
  try {
    const tenantId = req.tenantDomain;
    const parsed = stripCredentials(req.body || {});
    currentSequence++;
    const serverNow = Date.now();
    const event = {
      id: parsed.id || `evt_${serverNow}_${Math.random().toString(36).substring(2, 7)}`,
      seq: currentSequence,
      tenantId,
      type: parsed.type || 'generic_event',
      payload: parsed.payload !== undefined ? parsed.payload : parsed,
      senderId: parsed.senderId || 'unknown_client',
      timestamp: serverNow,
    };

    syncEventsHistory.push(event);
    if (syncEventsHistory.length > MAX_HISTORY) syncEventsHistory.shift();

    const eventMsg = `data: ${JSON.stringify(event)}\n\n`;
    for (const client of sseClients) {
      try {
        if (client.tenantId === tenantId) {
          if (!client.res.writableEnded && !client.res.destroyed) {
            client.res.write(eventMsg);
          } else {
            sseClients.delete(client);
          }
        }
      } catch {
        sseClients.delete(client);
      }
    }

    res.json({ success: true, tenantId, eventId: event.id, seq: event.seq, timestamp: event.timestamp });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.get('/api/lan-sync/history', requireTenant(), (req, res) => {
  const tenantId = req.tenantDomain;
  const sinceSeq = parseInt(req.query.sinceSeq, 10) || 0;
  const events = syncEventsHistory.filter((e) => (e.seq || 0) > sinceSeq && e.tenantId === tenantId);
  res.json({ events, tenantId, latestSeq: currentSequence, latestTimestamp: Date.now() });
});

app.post('/api/lan-sync/reset', requireTenant(), (req, res) => {
  const tenantId = req.tenantDomain;
  for (let i = syncEventsHistory.length - 1; i >= 0; i--) {
    if (syncEventsHistory[i].tenantId === tenantId) {
      syncEventsHistory.splice(i, 1);
    }
  }
  res.json({ ok: true, tenantId, reset: true });
});

// ─────────────────────────────────────────────────────────────
// 12. RESTAURANT ERP HYBRID CLOUD & POSTGRESQL SYNC
// ─────────────────────────────────────────────────────────────
app.get('/api/restaurant/sync', requireTenant((req) => req.query?.tenant || req.query?.tenant_id || req.query?.domain || req.headers['x-tenant-id'] || 'restaurant.mbasofthub.com'), async (req, res) => {
  try {
    const tenantId = req.tenantDomain;
    const [ordersRes, menuRes, tablesRes, settingsRes, storeRes] = await Promise.all([
      query(`SELECT * FROM restaurant_orders WHERE tenant_id = $1 ORDER BY id DESC LIMIT 500`, [tenantId]).catch(() => ({ rows: [] })),
      query(`SELECT * FROM restaurant_menu_items WHERE tenant_id = $1 AND is_available = true ORDER BY name ASC`, [tenantId]).catch(() => ({ rows: [] })),
      query(`SELECT * FROM restaurant_tables WHERE tenant_id = $1 ORDER BY table_number ASC`, [tenantId]).catch(() => ({ rows: [] })),
      query(`SELECT * FROM restaurant_settings WHERE tenant_id = $1`, [tenantId]).catch(() => ({ rows: [] })),
      query(`SELECT table_key, data, updated_at FROM restaurant_sync_store WHERE tenant_id = $1`, [tenantId]).catch(() => ({ rows: [] })),
    ]);

    const data = {};
    for (const row of storeRes.rows || []) {
      if (row.table_key && row.data !== undefined) {
        data[row.table_key] = stripCredentials(row.data);
      }
    }

    res.json({
      ok: true,
      tenantId,
      data,
      orders: ordersRes.rows.map(o => ({
        id: o.order_id,
        orderNumber: o.order_number,
        kotNumber: o.kot_number,
        orderType: o.order_type,
        tableId: o.table_id,
        tableNumber: o.table_number,
        roomNumber: o.room_number,
        customerName: o.customer_name,
        customerPhone: o.customer_phone,
        deliveryAddress: o.delivery_address,
        deliveryLocationUrl: o.delivery_location_url,
        riderId: o.rider_id,
        riderName: o.rider_name,
        waiterId: o.waiter_id,
        waiterName: o.waiter_name,
        waiterCommission: Number(o.waiter_commission) || 0,
        items: o.items || [],
        subtotal: Number(o.subtotal) || 0,
        discount: Number(o.discount) || 0,
        taxAmount: Number(o.tax_amount) || 0,
        serviceCharges: Number(o.service_charges) || 0,
        deliveryFee: Number(o.delivery_fee) || 0,
        totalAmount: Number(o.total_amount) || 0,
        paymentMethod: o.payment_method,
        paymentStatus: o.payment_status,
        status: o.status,
        timestamp: o.timestamp,
      })),
      menu: menuRes.rows.map(m => ({
        id: m.id,
        name: m.name,
        nameUrdu: m.name_urdu,
        category: m.category,
        price: Number(m.price) || 0,
        costPrice: Number(m.cost_price) || 0,
        portionType: m.portion_type,
        halfPrice: m.half_price ? Number(m.half_price) : undefined,
        fullPrice: m.full_price ? Number(m.full_price) : undefined,
        spicyLevel: m.spicy_level,
        prepTimeMins: m.prep_time_mins,
        calories: m.calories,
        image: m.image,
        barcode: m.barcode,
        isAvailable: m.is_available,
        variants: m.variants,
        modifiers: m.modifiers,
      })),
      tables: tablesRes.rows.map(t => ({
        id: t.id,
        tableNumber: t.table_number,
        capacity: t.capacity,
        floorId: t.floor_id,
        status: t.status,
        currentOrderId: t.current_order_id,
        waiterName: t.waiter_name,
        guestCount: t.guest_count,
      })),
      settings: settingsRes.rows.reduce((acc, row) => {
        acc[row.key] = row.value;
        return acc;
      }, {}),
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/restaurant/update', requireTenant((req) => req.query?.tenant || req.query?.tenant_id || req.query?.domain || req.headers['x-tenant-id'] || req.body?.tenant_id || 'restaurant.mbasofthub.com'), async (req, res) => {
  try {
    const tenantId = req.tenantDomain;
    const { table, tables } = req.body || {};
    const data = req.body?.data === null ? null : stripCredentials(req.body?.data);

    const entries = [];
    if (tables && typeof tables === 'object') {
      for (const [k, v] of Object.entries(tables)) {
        entries.push([k, v]);
      }
    } else if (table) {
      entries.push([table, data]);
    } else {
      return res.status(400).json({ ok: false, error: 'table or tables object is required' });
    }

    for (const [tblKey, rawVal] of entries) {
      const tblVal = rawVal === null ? null : stripCredentials(rawVal);
      if (tblVal === null) {
        await query(`DELETE FROM restaurant_sync_store WHERE tenant_id = $1 AND table_key = $2`, [tenantId, tblKey]);
      } else {
        await query(
          `INSERT INTO restaurant_sync_store (tenant_id, table_key, data, updated_at)
           VALUES ($1, $2, $3::jsonb, now())
           ON CONFLICT (tenant_id, table_key) DO UPDATE SET
             data = EXCLUDED.data,
             updated_at = now()`,
          [tenantId, tblKey, JSON.stringify(tblVal)]
        );
      }
    }

    res.json({ ok: true, tenantId, updatedTables: entries.map(([k]) => k) });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/restaurant/public-menu', async (req, res) => {
  try {
    const rawTenant = req.query?.tenant || req.query?.tenant_id || req.query?.domain || 'restaurant.mbasofthub.com';
    const tenantId = normalizeTenant(rawTenant);
    const storeRows = await query(
      `SELECT table_key, data FROM restaurant_sync_store WHERE tenant_id = $1 AND table_key IN ('menu_items', 'categories', 'tables', 'settings')`,
      [tenantId]
    ).catch(() => ({ rows: [] }));
    const data = {};
    for (const row of storeRows.rows || []) {
      data[row.table_key] = row.data;
    }
    const pubSettings = stripCredentials(data.settings || {});
    delete pubSettings.wifiPassword;
    res.json({
      ok: true,
      tenantId,
      menu_items: Array.isArray(data.menu_items) ? data.menu_items : [],
      categories: Array.isArray(data.categories) ? data.categories : [],
      tables: Array.isArray(data.tables) ? data.tables : [],
      settings: pubSettings,
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post('/api/restaurant/qr-order', qrOrderLimiter.middleware, async (req, res) => {
  try {
    const rawTenant = req.query?.tenant || req.query?.tenant_id || req.body?.tenant_id || 'restaurant.mbasofthub.com';
    const tenantId = normalizeTenant(rawTenant);
    const o = req.body || {};
    if (!o.items || !Array.isArray(o.items) || o.items.length === 0 || o.items.length > 100) {
      return res.status(400).json({ ok: false, error: 'Order items required' });
    }
    const tenantKnown = await query(
      `SELECT 1 FROM saas_domains WHERE domain = $1 UNION SELECT 1 FROM restaurant_sync_store WHERE tenant_id = $1 LIMIT 1`, [tenantId]
    ).catch(() => ({ rows: [] }));
    if (tenantKnown.rows.length === 0) {
      return res.status(404).json({ ok: false, error: 'Restaurant not found' });
    }
    const orderId = o.id || `qr_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
    const orderNumber = o.orderNumber || `QR-${Date.now().toString().slice(-4)}`;
    const kotNumber = Number(o.kotNumber) || Math.floor(200 + Math.random() * 700);
    const now = new Date().toISOString();

    await query(`
      INSERT INTO restaurant_orders (
        tenant_id, order_id, order_number, kot_number, order_type, table_id, table_number,
        customer_name, customer_phone, waiter_id, waiter_name, items,
        subtotal, discount, tax_amount, service_charges, delivery_fee, total_amount,
        payment_method, payment_status, status, timestamp
      )
      VALUES ($1,$2,$3,$4,'dine_in',$5,$6,$7,$8,'QR-GUEST','QR Table Guest',$9::jsonb,$10,0,$11,$12,0,$13,'cash','pending','counter_review',$14)
      ON CONFLICT (tenant_id, order_id) DO NOTHING
    `, [
      tenantId, orderId, orderNumber, kotNumber,
      o.tableId || null, o.tableNumber || 'QR', o.customerName || 'QR Table Guest', o.customerPhone || null,
      JSON.stringify(o.items), Number(o.subtotal) || 0, Number(o.taxAmount) || 0,
      Number(o.serviceCharges) || 0, Number(o.totalAmount) || 0, now
    ]);

    res.json({ ok: true, tenantId, orderId, orderNumber, kotNumber });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post('/api/restaurant/orders', requireTenant((req) => resolveTenantId(req, 'restaurant.mbasofthub.com')), async (req, res) => {
  try {
    const tenantId = req.tenantDomain;
    const o = req.body;
    if (!o.id || !o.orderNumber) {
      return res.status(400).json({ error: 'order id and orderNumber required' });
    }

    await query(`
      INSERT INTO restaurant_orders (
        tenant_id, order_id, order_number, kot_number, order_type, table_id, table_number,
        room_number, customer_name, customer_phone, delivery_address, delivery_location_url,
        rider_id, rider_name, waiter_id, waiter_name, waiter_commission, items,
        subtotal, discount, tax_amount, service_charges, delivery_fee, total_amount,
        payment_method, payment_status, status, timestamp
      )
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18::jsonb, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28)
      ON CONFLICT (tenant_id, order_id) DO UPDATE SET
        payment_status = EXCLUDED.payment_status,
        payment_method = EXCLUDED.payment_method,
        status = EXCLUDED.status,
        delivery_location_url = EXCLUDED.delivery_location_url,
        rider_id = EXCLUDED.rider_id,
        rider_name = EXCLUDED.rider_name
    `, [
      tenantId, o.id, o.orderNumber, o.kotNumber || null, o.orderType || 'dine_in',
      o.tableId || null, o.tableNumber || null, o.roomNumber || null,
      o.customerName || null, o.customerPhone || null, o.deliveryAddress || null,
      o.deliveryLocationUrl || null, o.riderId || null, o.riderName || null,
      o.waiterId || null, o.waiterName || null, Number(o.waiterCommission) || 0,
      JSON.stringify(o.items || []), Number(o.subtotal) || 0, Number(o.discount) || 0,
      Number(o.taxAmount) || 0, Number(o.serviceCharges) || 0, Number(o.deliveryFee) || 0,
      Number(o.totalAmount) || 0, o.paymentMethod || 'cash', o.paymentStatus || 'pending',
      o.status || 'kot_printed', o.timestamp || new Date().toISOString()
    ]);

    res.json({ ok: true, tenantId, saved: o.id });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/restaurant/sync-batch', requireTenant((req) => resolveTenantId(req, 'restaurant.mbasofthub.com')), async (req, res) => {
  try {
    const tenantId = req.tenantDomain;
    const { orders = [] } = req.body;
    let savedOrders = 0;

    for (const o of orders) {
      if (!o.id || !o.orderNumber) continue;
      await query(`
        INSERT INTO restaurant_orders (
          tenant_id, order_id, order_number, kot_number, order_type, table_id, table_number,
          room_number, customer_name, customer_phone, delivery_address, delivery_location_url,
          rider_id, rider_name, waiter_id, waiter_name, waiter_commission, items,
          subtotal, discount, tax_amount, service_charges, delivery_fee, total_amount,
          payment_method, payment_status, status, timestamp
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18::jsonb, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28)
        ON CONFLICT (tenant_id, order_id) DO NOTHING
      `, [
        tenantId, o.id, o.orderNumber, o.kotNumber || null, o.orderType || 'dine_in',
        o.tableId || null, o.tableNumber || null, o.roomNumber || null,
        o.customerName || null, o.customerPhone || null, o.deliveryAddress || null,
        o.deliveryLocationUrl || null, o.riderId || null, o.riderName || null,
        o.waiterId || null, o.waiterName || null, Number(o.waiterCommission) || 0,
        JSON.stringify(o.items || []), Number(o.subtotal) || 0, Number(o.discount) || 0,
        Number(o.taxAmount) || 0, Number(o.serviceCharges) || 0, Number(o.deliveryFee) || 0,
        Number(o.totalAmount) || 0, o.paymentMethod || 'cash', o.paymentStatus || 'pending',
        o.status || 'kot_printed', o.timestamp || new Date().toISOString()
      ]);
      savedOrders++;
    }

    res.json({ ok: true, tenantId, synced: { orders: savedOrders } });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─────────────────────────────────────────────────────────────
// 14. SCHOOL & MADRASA ERP CLOUD SYNC APIS (MULTI-TENANT ISOLATED)
// ─────────────────────────────────────────────────────────────
app.get('/api/school/sync', requireTenant((req) => req.query?.tenant || req.query?.tenant_id || req.query?.domain || req.headers['x-tenant-id'] || 'school.mbasofthub.com'), async (req, res) => {
  try {
    const tenantId = req.tenantDomain;

    const storeRows = await query(
      `SELECT table_key, data, updated_at FROM school_sync_store WHERE tenant_id = $1`,
      [tenantId]
    ).catch(() => ({ rows: [] }));

    const data = {};
    for (const row of storeRows.rows || []) {
      if (row.table_key && row.data !== undefined) {
        data[row.table_key] = stripCredentials(row.data);
      }
    }

    // Include structured legacy rows only if requested tenant matches default_school or school.mbasofthub.com and store is empty
    if (Object.keys(data).length === 0) {
      const [studentsRes, teachersRes, classesRes, feesRes, settingsRes] = await Promise.all([
        query(`SELECT * FROM school_students WHERE tenant_id = $1 ORDER BY roll_number ASC LIMIT 1000`, [tenantId]).catch(() => ({ rows: [] })),
        query(`SELECT * FROM school_teachers WHERE tenant_id = $1 ORDER BY name ASC`, [tenantId]).catch(() => ({ rows: [] })),
        query(`SELECT * FROM school_classes WHERE tenant_id = $1 ORDER BY name ASC`, [tenantId]).catch(() => ({ rows: [] })),
        query(`SELECT * FROM school_fees WHERE tenant_id = $1 ORDER BY id DESC LIMIT 500`, [tenantId]).catch(() => ({ rows: [] })),
        query(`SELECT * FROM school_settings WHERE tenant_id = $1`, [tenantId]).catch(() => ({ rows: [] })),
      ]);

      return res.json({
        ok: true,
        tenantId,
        data,
        students: stripCredentials(studentsRes.rows),
        teachers: stripCredentials(teachersRes.rows),
        classes: classesRes.rows,
        fees: stripCredentials(feesRes.rows),
        settings: stripCredentials(settingsRes.rows.reduce((acc, row) => {
          acc[row.key] = row.value;
          return acc;
        }, {})),
      });
    }

    res.json({
      ok: true,
      tenantId,
      data,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/school/update', requireTenant((req) => req.query?.tenant || req.query?.tenant_id || req.query?.domain || req.headers['x-tenant-id'] || req.body?.tenant_id || 'school.mbasofthub.com'), async (req, res) => {
  try {
    const tenantId = req.tenantDomain;
    const { table, tables } = req.body || {};
    const data = req.body?.data === null ? null : stripCredentials(req.body?.data);

    const entries = [];
    if (tables && typeof tables === 'object') {
      for (const [k, v] of Object.entries(tables)) {
        entries.push([k, v]);
      }
    } else if (table) {
      entries.push([table, data]);
    } else {
      return res.status(400).json({ ok: false, error: 'table or tables object is required' });
    }

    for (const [tblKey, rawVal] of entries) {
      const tblVal = rawVal === null ? null : stripCredentials(rawVal);
      if (tblVal === null) {
        await query(`DELETE FROM school_sync_store WHERE tenant_id = $1 AND table_key = $2`, [tenantId, tblKey]);
      } else {
        await query(
          `INSERT INTO school_sync_store (tenant_id, table_key, data, updated_at)
           VALUES ($1, $2, $3::jsonb, now())
           ON CONFLICT (tenant_id, table_key) DO UPDATE SET
             data = EXCLUDED.data,
             updated_at = now()`,
          [tenantId, tblKey, JSON.stringify(tblVal)]
        );
      }
    }

    res.json({ ok: true, tenantId, updatedTables: entries.map(([k]) => k) });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/school/sync-batch', requireTenant((req) => req.query?.tenant || req.query?.tenant_id || req.headers['x-tenant-id'] || req.body?.tenant_id || 'school.mbasofthub.com'), async (req, res) => {
  try {
    const tenant_id = req.tenantDomain;
    const { students = [], fees = [], settings } = req.body;
    let savedStudents = 0;
    let savedFees = 0;

    for (const s of students) {
      if (!s.id || !s.name) continue;
      await query(`
        INSERT INTO school_students (id, tenant_id, roll_number, name, father_name, class_id, class_name, phone, status, data, updated_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, now())
        ON CONFLICT (tenant_id, id) DO UPDATE SET
          roll_number = EXCLUDED.roll_number,
          name = EXCLUDED.name,
          father_name = EXCLUDED.father_name,
          class_id = EXCLUDED.class_id,
          class_name = EXCLUDED.class_name,
          phone = EXCLUDED.phone,
          status = EXCLUDED.status,
          data = EXCLUDED.data,
          updated_at = now()
      `, [
        s.id, tenant_id, s.rollNumber || s.roll_number || null, s.name,
        s.fatherName || s.father_name || null, s.classId || s.class_id || null,
        s.className || s.class_name || null, s.phone || null, s.status || 'Active',
        JSON.stringify(stripCredentials(s))
      ]);
      savedStudents++;
    }

    for (const f of fees) {
      if (!f.id) continue;
      await query(`
        INSERT INTO school_fees (id, tenant_id, student_id, student_name, amount, amount_paid, status, period_month, period_year, data, updated_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, now())
        ON CONFLICT (tenant_id, id) DO UPDATE SET
          amount = EXCLUDED.amount,
          amount_paid = EXCLUDED.amount_paid,
          status = EXCLUDED.status,
          period_month = EXCLUDED.period_month,
          period_year = EXCLUDED.period_year,
          data = EXCLUDED.data,
          updated_at = now()
      `, [
        f.id, tenant_id, f.studentId || f.student_id || null, f.studentName || f.student_name || null,
        Number(f.amount) || 0, Number(f.amountPaid || f.amount_paid) || 0, f.status || 'Unpaid',
        Number(f.periodMonth || f.period_month) || null, Number(f.periodYear || f.period_year) || null,
        JSON.stringify(stripCredentials(f))
      ]);
      savedFees++;
    }

    if (settings && typeof settings === 'object') {
      for (const [k, v] of Object.entries(settings)) {
        await query(`
          INSERT INTO school_settings (tenant_id, key, value, updated_at)
          VALUES ($1, $2, $3::jsonb, now())
          ON CONFLICT (tenant_id, key) DO UPDATE SET
            value = EXCLUDED.value,
            updated_at = now()
        `, [tenant_id, k, JSON.stringify(v)]);
      }
    }

    res.json({ ok: true, synced: { students: savedStudents, fees: savedFees } });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─────────────────────────────────────────────────────────────
// 15. SHOPPIGO RETAIL & ENTERPRISE CLOUD SYNC APIS
// ─────────────────────────────────────────────────────────────
app.get('/api/shopigo/sync', requireTenant((req) => req.query.tenant_id || req.headers['x-tenant-domain'] || 'shopigo.pages.dev'), async (req, res) => {
  try {
    const tenantId = req.tenantDomain;
    const [productsRes, customersRes, salesRes, settingsRes, storeRes] = await Promise.all([
      query(`SELECT * FROM shopigo_products WHERE tenant_id = $1 AND is_active = true ORDER BY name ASC LIMIT 1000`, [tenantId]).catch(() => ({ rows: [] })),
      query(`SELECT * FROM shopigo_customers WHERE tenant_id = $1 ORDER BY name ASC LIMIT 500`, [tenantId]).catch(() => ({ rows: [] })),
      query(`SELECT * FROM shopigo_sales WHERE tenant_id = $1 ORDER BY id DESC LIMIT 2000`, [tenantId]).catch(() => ({ rows: [] })),
      query(`SELECT * FROM shopigo_settings WHERE tenant_id = $1`, [tenantId]).catch(() => ({ rows: [] })),
      query(`SELECT table_key, data, updated_at FROM shopigo_sync_store WHERE tenant_id = $1`, [tenantId]).catch(() => ({ rows: [] })),
    ]);

    const tables = {};
    let latestUpdate = null;
    for (const row of storeRes.rows || []) {
      tables[row.table_key] = stripCredentials(row.data);
      if (!latestUpdate || (row.updated_at && new Date(row.updated_at) > new Date(latestUpdate))) {
        latestUpdate = row.updated_at;
      }
    }

    res.json({
      ok: true,
      tenantId,
      server_time: new Date().toISOString(),
      updated_at: latestUpdate,
      tables,
      products: Array.isArray(tables.products) ? tables.products : productsRes.rows,
      customers: Array.isArray(tables.customers) ? tables.customers : customersRes.rows,
      sales: Array.isArray(tables.sales_cache) ? tables.sales_cache : salesRes.rows,
      settings: (tables.settings && typeof tables.settings === 'object' && !Array.isArray(tables.settings))
        ? tables.settings
        : settingsRes.rows.reduce((acc, row) => {
            acc[row.key] = row.value;
            return acc;
          }, {}),
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/shopigo/sync-batch', requireTenant((req) => req.headers['x-tenant-domain'] || req.body?.tenant_id || 'shopigo.pages.dev'), async (req, res) => {
  try {
    const { sales = [], products = [], tables = null } = req.body || {};
    const tenantId = req.tenantDomain;
    const tenant_id = tenantId;
    let savedSales = 0;
    let savedProducts = 0;
    let savedTables = 0;

    if (tables && typeof tables === 'object') {
      for (const [tblKey, tblData] of Object.entries(tables)) {
        if (!tblKey || tblData === undefined) continue;
        await query(
          `INSERT INTO shopigo_sync_store (tenant_id, table_key, data, updated_at)
           VALUES ($1, $2, $3::jsonb, now())
           ON CONFLICT (tenant_id, table_key) DO UPDATE SET
             data = EXCLUDED.data,
             updated_at = now()`,
          [tenantId, String(tblKey).slice(0, 64), JSON.stringify(stripCredentials(tblData))]
        );
        savedTables++;
      }
    }

    for (const s of sales) {
      const clientUuid = s.client_uuid || s.clientUuid || s.id;
      if (!clientUuid) continue;

      await query(`
        INSERT INTO shopigo_sales (
          tenant_id, client_uuid, invoice_no, customer_id, customer_name,
          items, subtotal, discount, tax, total, payment_method, status, created_at
        )
        VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10, $11, $12, $13)
        ON CONFLICT (tenant_id, client_uuid) DO NOTHING
      `, [
        tenant_id, clientUuid, s.invoice_no || s.invoiceNo || null,
        s.customer_id || s.customerId || null, s.customer_name || s.customerName || null,
        JSON.stringify(s.items || []), Number(s.subtotal) || 0, Number(s.discount) || 0,
        Number(s.tax) || 0, Number(s.total) || 0, s.payment_method || s.paymentMethod || 'cash',
        s.status || 'completed', s.created_at || new Date().toISOString()
      ]);
      savedSales++;
    }

    for (const p of products) {
      if (!p.id || !p.name) continue;
      await query(`
        INSERT INTO shopigo_products (id, tenant_id, name, category, barcode, cost_price, sale_price, stock_qty, min_stock, is_active, data, updated_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb, now())
        ON CONFLICT (tenant_id, id) DO UPDATE SET
          name = EXCLUDED.name,
          category = EXCLUDED.category,
          barcode = EXCLUDED.barcode,
          cost_price = EXCLUDED.cost_price,
          sale_price = EXCLUDED.sale_price,
          stock_qty = EXCLUDED.stock_qty,
          is_active = EXCLUDED.is_active,
          data = EXCLUDED.data,
          updated_at = now()
      `, [
        p.id, tenant_id, p.name, p.category || null, p.barcode || null,
        Number(p.costPrice || p.cost_price) || 0, Number(p.salePrice || p.sale_price) || 0,
        Number(p.stockQty || p.stock_qty) || 0, Number(p.minStock || p.min_stock) || 5,
        p.isActive !== undefined ? p.isActive : true, JSON.stringify(stripCredentials(p))
      ]);
      savedProducts++;
    }

    res.json({ ok: true, tenantId, synced: { sales: savedSales, products: savedProducts, tables: savedTables } });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─────────────────────────────────────────────────────────────
// 16. HUMRAZ RICE (RICE COMMISSION AGENT) CLOUD SYNC APIS
// ─────────────────────────────────────────────────────────────
// Same tenant-token sync contract as School/Restaurant/Shopigo: the tenant
// is the <slug>.humraz.mbasofthub.com domain minted at signup, carried as
// ?tenant= (or tenant_id/domain query, x-tenant-id / x-tenant-domain
// header, or body tenant_id) and authenticated with the tenant_session JWT
// (Authorization: Bearer <tenantToken> or x-tenant-token). Data lives in
// rice_sync_store as one JSONB row per (tenant, table_key); plaintext
// credential fields (password/pin/...) are stripped on write and read, so
// Munshi PINs must sync as pinHash, never as pin.
// Expected table_keys (frontend collections): settings, parties, aamad,
// boli_sales, hisaab, parchis, khata_entries, payments, godown_stock,
// rokar, expenses, munshis, audit_log, whatsapp_log.
const RICE_PORTAL_HOST = 'humraz.mbasofthub.com';
const riceTenantFromReq = (req) =>
  req.query?.tenant || req.query?.tenant_id || req.query?.domain ||
  req.headers['x-tenant-id'] || req.headers['x-tenant-domain'] ||
  req.body?.tenant_id || RICE_PORTAL_HOST;

function riceTableEntries(body) {
  const entries = [];
  if (body?.tables && typeof body.tables === 'object' && !Array.isArray(body.tables)) {
    for (const [k, v] of Object.entries(body.tables)) entries.push([k, v]);
  } else if (body?.table) {
    entries.push([body.table, body.data === undefined ? null : body.data]);
  }
  return entries;
}

async function writeRiceTables(tenantId, entries) {
  const updatedTables = [];
  for (const [rawKey, rawVal] of entries) {
    const tblKey = String(rawKey || '').trim().slice(0, 64);
    if (!tblKey) continue;
    const tblVal = rawVal === null || rawVal === undefined ? null : stripCredentials(rawVal);
    if (tblVal === null) {
      await query(`DELETE FROM rice_sync_store WHERE tenant_id = $1 AND table_key = $2`, [tenantId, tblKey]);
    } else {
      await query(
        `INSERT INTO rice_sync_store (tenant_id, table_key, data, updated_at)
         VALUES ($1, $2, $3::jsonb, now())
         ON CONFLICT (tenant_id, table_key) DO UPDATE SET
           data = EXCLUDED.data,
           updated_at = now()`,
        [tenantId, tblKey, JSON.stringify(tblVal)]
      );
    }
    updatedTables.push(tblKey);
  }
  return updatedTables;
}

app.get('/api/rice/sync', requireTenant(riceTenantFromReq), async (req, res) => {
  try {
    const tenantId = req.tenantDomain;
    let storeRes = await query(
      `SELECT table_key, data, updated_at FROM rice_sync_store WHERE tenant_id = $1`,
      [tenantId]
    ).catch(() => ({ rows: [] }));
    // Lazy seed: a registered RICE tenant with an empty store (created
    // before seeding existed, or via admin key issue) gets the default
    // katoti rates + one Gudam on first pull instead of a blank app.
    if (!storeRes.rows?.length) {
      const dom = await query(
        `SELECT client_name, product_code FROM saas_domains WHERE domain = $1 LIMIT 1`, [tenantId]
      ).catch(() => ({ rows: [] }));
      if (dom.rows[0] && canonicalSaasProduct(dom.rows[0].product_code || '') === 'RICE') {
        await seedRiceTenantDefaults(query, tenantId, dom.rows[0].client_name || '').catch(() => {});
        storeRes = await query(
          `SELECT table_key, data, updated_at FROM rice_sync_store WHERE tenant_id = $1`,
          [tenantId]
        ).catch(() => storeRes);
      }
    }

    const data = {};
    let latestUpdate = null;
    for (const row of storeRes.rows || []) {
      if (row.table_key && row.data !== undefined) {
        data[row.table_key] = stripCredentials(row.data);
      }
      if (!latestUpdate || (row.updated_at && new Date(row.updated_at) > new Date(latestUpdate))) {
        latestUpdate = row.updated_at;
      }
    }

    res.json({
      ok: true,
      tenantId,
      productCode: 'RICE',
      server_time: new Date().toISOString(),
      updated_at: latestUpdate,
      data,
      tables: data,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/rice/update', requireTenant(riceTenantFromReq), async (req, res) => {
  try {
    const tenantId = req.tenantDomain;
    const entries = riceTableEntries(req.body || {});
    if (!entries.length) {
      return res.status(400).json({ ok: false, error: 'table or tables object is required' });
    }
    const updatedTables = await writeRiceTables(tenantId, entries);
    res.json({ ok: true, tenantId, productCode: 'RICE', updatedTables });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/rice/sync-batch', requireTenant(riceTenantFromReq), async (req, res) => {
  try {
    const tenantId = req.tenantDomain;
    const entries = riceTableEntries(req.body || {});
    if (!entries.length) {
      return res.status(400).json({ ok: false, error: 'tables object is required' });
    }
    const updatedTables = await writeRiceTables(tenantId, entries);
    res.json({ ok: true, tenantId, productCode: 'RICE', synced: { tables: updatedTables.length }, updatedTables });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});


// ─────────────────────────────────────────────────────────────
// 17. GHAR KHARCHA (PRIVATE FAMILY EXPENSE) CLOUD SYNC APIS
// ─────────────────────────────────────────────────────────────
// Private product: no public signup/trial (demo-request + start-trial
// reject GHAR); the tenant is minted only from the admin panel
// (Approve / Issue SaaS Key, product GHAR, duration 999 = lifetime),
// domain <slug>.ghar.mbasofthub.com. Same tenant-token sync contract
// as RICE; data in ghar_sync_store, credentials stripped (bhai PINs
// sync only as pinHash).
const GHAR_PORTAL_HOST = 'ghar.mbasofthub.com';
const gharTenantFromReq = (req) =>
  req.query?.tenant || req.query?.tenant_id || req.query?.domain ||
  req.headers['x-tenant-id'] || req.headers['x-tenant-domain'] ||
  req.body?.tenant_id || GHAR_PORTAL_HOST;

async function writeGharTables(tenantId, entries) {
  const updatedTables = [];
  for (const [rawKey, rawVal] of entries) {
    const tblKey = String(rawKey || '').trim().slice(0, 64);
    if (!tblKey) continue;
    const tblVal = rawVal === null || rawVal === undefined ? null : stripCredentials(rawVal);
    if (tblVal === null) {
      await query(`DELETE FROM ghar_sync_store WHERE tenant_id = $1 AND table_key = $2`, [tenantId, tblKey]);
    } else {
      await query(
        `INSERT INTO ghar_sync_store (tenant_id, table_key, data, updated_at)
         VALUES ($1, $2, $3::jsonb, now())
         ON CONFLICT (tenant_id, table_key) DO UPDATE SET
           data = EXCLUDED.data,
           updated_at = now()`,
        [tenantId, tblKey, JSON.stringify(tblVal)]
      );
    }
    updatedTables.push(tblKey);
  }
  return updatedTables;
}

app.get('/api/ghar/sync', requireTenant(gharTenantFromReq), async (req, res) => {
  try {
    const tenantId = req.tenantDomain;
    const storeRes = await query(
      `SELECT table_key, data, updated_at FROM ghar_sync_store WHERE tenant_id = $1`,
      [tenantId]
    ).catch(() => ({ rows: [] }));
    const data = {};
    let latestUpdate = null;
    for (const row of storeRes.rows || []) {
      if (row.table_key && row.data !== undefined) data[row.table_key] = stripCredentials(row.data);
      if (!latestUpdate || (row.updated_at && new Date(row.updated_at) > new Date(latestUpdate))) latestUpdate = row.updated_at;
    }
    res.json({ ok: true, tenantId, productCode: 'GHAR', server_time: new Date().toISOString(), updated_at: latestUpdate, data, tables: data });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/ghar/update', requireTenant(gharTenantFromReq), async (req, res) => {
  try {
    const tenantId = req.tenantDomain;
    const entries = riceTableEntries(req.body || {});
    if (!entries.length) return res.status(400).json({ ok: false, error: 'table or tables object is required' });
    const updatedTables = await writeGharTables(tenantId, entries);
    res.json({ ok: true, tenantId, productCode: 'GHAR', updatedTables });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/ghar/sync-batch', requireTenant(gharTenantFromReq), async (req, res) => {
  try {
    const tenantId = req.tenantDomain;
    const entries = riceTableEntries(req.body || {});
    if (!entries.length) return res.status(400).json({ ok: false, error: 'tables object is required' });
    const updatedTables = await writeGharTables(tenantId, entries);
    res.json({ ok: true, tenantId, productCode: 'GHAR', synced: { tables: updatedTables.length }, updatedTables });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─────────────────────────────────────────────────────────────
// 7. MBA SOFTHUB DESKTOP HWID TRIAL/LICENSE V2 + ADMIN DASHBOARD
// ─────────────────────────────────────────────────────────────
const { requireAdmin, computeSaasDomainHash8, evaluateMachineEntitlement } = mountDesktopAndAdminRoutes(app, { query, jwtSecret: JWT_SECRET });
mountSynvoiceProxyRoutes(app, { query, requireAdmin, evaluateMachineEntitlement });
mountAnalyticsAndDemoRoutes(app, {
  query,
  requireAdmin,
  canonicalSaasProduct,
  evaluateIpTrialRow,
  approveSaasDomainTrial,
  issueSaasDomainKey,
  revokeSaasDomainRecord,
  computeSaasDomainHash8,
  jwtSecret: JWT_SECRET,
  normalizeTenant,
  defaultClientNameForProduct,
  seedRiceTenantDefaults,
});
mountSaasAiRoutes(app, { query, normalizeTenant, requireTenant, createRateLimiter });
// Device approval registry: tenant register/status + master admin
// approve/reject/block/unblock + per-tenant mode/limit (devices.js).
mountDeviceRoutes(app, {
  query,
  resolveAuth: tenantAuth.resolveAuth,
  isMasterAuthorized,
  normalizeTenant,
  audit: (req, ev, dom, det) => auditLog(query, req, ev, dom, det),
  deviceLimiter: createRateLimiter({ windowMs: 15 * 60 * 1000, max: 60 }),
});
mountHardwareAdminRoutes(app, { query, isMasterAuthorized, normalizeTenant });
const adminPublicDir = path.resolve(__dirname_idx, '..', 'public', 'admin');
app.get('/admin', (_req, res) => res.sendFile(path.join(adminPublicDir, 'index.html')));
app.use('/admin', express.static(adminPublicDir));

// Start Server
// Daily snapshot scheduler: runs the backup once per PKT day at/after
// 03:00 PKT (15-minute checks), and once shortly after boot when today's
// daily snapshots are missing (e.g. the server was down at 03:00). The run
// itself is idempotent per day, so restarts and overlaps are safe. Snapshot
// failures are logged, never fatal.
let snapshotRunInFlight = false;
let snapshotLastRunDate = '';
async function runSnapshotsGuarded(reason) {
  if (snapshotRunInFlight) return;
  snapshotRunInFlight = true;
  try {
    const summary = await runDailySnapshots({ query, now: new Date(), kind: 'daily' });
    snapshotLastRunDate = summary.date;
    const created = Object.values(summary.stores).reduce((n, s) => n + s.created, 0) + (summary.platform?.created ? 1 : 0);
    console.log(`🗄️ Daily snapshots (${reason}) ${summary.date}: created=${created} pruned=${summary.pruned} errors=${summary.errors.length}`);
    if (summary.errors.length) console.warn('Snapshot run errors:', summary.errors.slice(0, 10));
  } catch (err) {
    console.error('❌ Daily snapshot run failed:', err.message);
  } finally {
    snapshotRunInFlight = false;
  }
}
function startSnapshotScheduler() {
  const check = async () => {
    try {
      const now = new Date();
      const today = pktDateString(now);
      if (snapshotLastRunDate === today) return;
      if (pktHour(now) >= 3) await runSnapshotsGuarded('scheduled 03:00 PKT');
    } catch (err) {
      console.error('Snapshot scheduler check failed:', err.message);
    }
  };
  setInterval(check, 15 * 60 * 1000).unref?.();
  // Boot catch-up: if today's daily snapshots are missing entirely, take
  // them now instead of waiting for tomorrow's 03:00 window.
  setTimeout(async () => {
    try {
      const today = pktDateString(new Date());
      if (!(await hasSnapshotsForDate({ query, dateStr: today }))) {
        await runSnapshotsGuarded('boot catch-up');
      } else {
        snapshotLastRunDate = today;
      }
      await check();
    } catch (err) {
      console.error('Snapshot boot check failed:', err.message);
    }
  }, 30 * 1000).unref?.();
}

async function start() {
  await initSchema();
  startSnapshotScheduler();
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`=======================================================`);
    console.log(`🚀 PHARMIGO BACKEND SERVER RUNNING ON PORT ${PORT}`);
    console.log(`📡 Local:   http://localhost:${PORT}`);
    console.log(`🌐 Network: http://${getLocalMachineHwid().hwid}:${PORT}`);
    console.log(`⚡ PostgreSQL Database Connected`);
    console.log(`=======================================================`);
  });
}

export { app };

if (process.env.NODE_ENV !== 'test') {
  start().catch((err) => {
    console.error('❌ Failed to start Pharmigo backend:', err);
    process.exit(1);
  });
}
